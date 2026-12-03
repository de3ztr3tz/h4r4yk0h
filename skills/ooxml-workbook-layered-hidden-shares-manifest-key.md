---
id: ooxml-workbook-layered-hidden-shares-manifest-key
name: ooxml-workbook-layered-hidden-shares-manifest-key
status: library
category: forensics
phase: analysis
tags: [ooxml, xlsm, sharedstrings, rph, comments, veryhidden-sheet, customxml, aes-cbc, manifest, macro-workbook]
conditions_tested:
  - "Macro-enabled .xlsm unpacked with unzip/python zipfile; four secret fragments hidden in four different OOXML layers; fragments verified by SHA256 values stored in an encrypted manifest; final archive password derived from the fragments."
  - "Python 3 with xml.etree and cryptography (AES-CBC); 7z for AES-encrypted archives."
limitations:
  - "Tested on one workbook; the part names (comments1.xml, customXml/item1.xml) and the KDF (SHA256 of a passphrase, zero IV, first block filler) were specific to that generator and must be re-derived."
  - "Formula-generated VBA was evaluated from cached cell values (<v>), not by recalculating in Excel; workbooks with volatile or uncached formulas need LibreOffice recalculation."
  - "Did not test .xlsb, password-protected workbooks, or macros that must actually be executed."
  - "The passphrase-in-a-sheet and 'concat in manifest order' key schedule is one observed pattern, not a general rule."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: [T1027, T1027.013, T1140]
---

## Trigger

A forensics task ships a macro-enabled workbook (`.xlsm`/`.xlsx`) plus a locked
archive and hints that the secret is "split", "shared", or "scattered". The
visible sheets and the VBA project look innocent or contain only a benign
message box, and visible sheets carry plausible-looking fragment strings
(`deadbeef`, `00000000`, ...) that are decoys.

### Fast applicability check

```bash
mkdir -p $WORK/x && unzip -o -q "$WORKBOOK" -d $WORK/x
ls $WORK/x/xl $WORK/x/customXml 2>/dev/null
grep -c '<rPh' $WORK/x/xl/sharedStrings.xml
grep -o 'state="[a-zA-Z]*"' $WORK/x/xl/workbook.xml | sort | uniq -c
grep -o '<color rgb="[0-9A-F]*"' $WORK/x/xl/comments*.xml | sort | uniq -c
```

**Positive signal:** nonzero `<rPh` count, a sheet with `state="veryHidden"`,
a comment with several font colours, and/or `customXml/item*.xml` holding a
long base64 blob. Two or more of these means layered hiding.
**Negative signal:** none of those parts exist; use ordinary VBA/macro triage.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Local artifact files |
| Network position | None |
| Tools required | unzip or Python zipfile, Python 3 + `cryptography`, 7z, optionally oletools |
| Credentials | Archive container password may itself come from another artifact (e.g. QR image) |

## Procedure

### Step 1: Unpack and inventory every layer

```bash
python3 -I - <<'PY'
import zipfile,sys
z=zipfile.ZipFile(sys.argv[1] if len(sys.argv)>1 else "$WORKBOOK")
for i in z.infolist(): print(i.file_size, i.filename)
PY
```

Note: sheets (including veryHidden), `sharedStrings.xml`, `comments*.xml`,
`customXml/*`, `docProps`, `vbaProject.bin`.

### Step 2: Phonetic (rPh) runs in sharedStrings

`<rPh>` elements are furigana/phonetic annotations that Excel does not show in
normal rendering. Concatenate the `<t>` text of the `rPh` children per `<si>`.

```python
for si in root:
    s = "".join(t.text or "" for ph in si.iter(NS+"rPh") for t in ph.iter(NS+"t"))
```

Expect several candidates per pattern (`SHARE_n_{...}`); keep all, including
decoy-looking ones, and let the hash check in Step 7 choose.

### Step 3: Colour-split comment runs

Group `<r>` runs in `comments*.xml` by `rPr/color@rgb` and concatenate each group.
One colour's group forms a clean token; other colours are filler.

```python
groups.setdefault(color_rgb, []).append(text)   # then "".join per colour
```

### Step 4: veryHidden sheet formulas that rebuild code

veryHidden sheets cannot be unhidden from the UI. Read their `<f>` formulas,
resolve each referenced cell on the data sheet from cached `<v>` values, and
join the characters (glyphs may be repeated across columns, take every Nth).
Read the generated VBA literally: if a variable is assigned a literal and then
overwritten, the first literal is the decoy-or-real candidate; test both, and
also test the string reversed.

### Step 5: Locate the key material for encrypted customXml

Look in sheets/sharedStrings for a labelled row (for example a KDF/passphrase
key-value pair). Derive `key = SHA256(passphrase)`.

### Step 6: Decrypt customXml payloads

```python
blob = base64.b64decode(re.search(r"<payload[^>]*>([^<]+)", xml).group(1))
plain = Cipher(algorithms.AES(key), modes.CBC(b"\0"*16)).decryptor()
plain = plain.update(blob) + plain.finalize()   # strip PKCS7 padding
# if the first 16 bytes are garbage, drop block 0 and read from offset 16
```

If garbage persists, try IV from the first 16 bytes of the blob, then other
KDFs. One payload typically holds a fragment, another a JSON manifest
(fragment order, per-fragment SHA256, a KDF description).

### Step 7: Verify fragments against the manifest, then derive the secret

```python
ok = hashlib.sha256(cand.encode()).hexdigest() == manifest["share_hashes"][str(i)]
secret = hashlib.sha256("".join(shares[i] for i in manifest["order"]).encode()).hexdigest()
```

Only hash-matching candidates are accepted; this rejects every decoy.

### Step 8: Open the locked archive

```bash
7z x -p"$DERIVED" -o$OUT "$ARCHIVE"
```

## Expected success signal

Exactly one candidate per fragment matches its manifest hash, all fragments are
recovered, and the derived password opens the archive on the first try.

## Verification

```bash
7z t -p"$DERIVED" "$ARCHIVE" | tail -3     # "Everything is Ok"
```

**Confirmed when:** archive test passes and the extracted file is readable.
The manifest hashes are the independent oracle; a fragment that merely "looks
right" is not confirmed until its SHA256 matches.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| oletools | `olevba $WORKBOOK`, `oleid $WORKBOOK` | Finds VBA only; would have shown just a decoy macro here |
| LibreOffice headless | `soffice --headless --convert-to csv:"Text - txt - csv (StarCalc)":44,34,76,1,,0,false,true,false,false,false,-1 $WORKBOOK` | Recalculates formulas and exports all sheets incl. hidden ones |
| openpyxl | `openpyxl.load_workbook(p, keep_vba=True)` | Easy sheet states; drops rPh and comment run colours on read |

## Known false positives

- Fragment-shaped strings on visible sheets and in `person.xml`-style parts are
  decoys; the manifest hash is the only arbiter.
- A macro with a harmless message box does not mean macros are irrelevant;
  the real code may be assembled by formulas rather than stored in vbaProject.bin.
- A variable that is reassigned later in generated VBA: the displayed value is
  the decoy, the earlier literal may be the real one.
- Garbled first CBC block can be deliberate filler and not a wrong key.

## Failures

- Decrypting with the correct key but wrong block offset yields correct text
  only after the first 16 bytes; do not conclude the key is wrong from block 0.
- Concatenating fragments in numeric rather than manifest order yields a wrong
  derived password with no error until the archive open fails.

## Stop conditions

Stop after two layers fail to yield a candidate that passes the independent check (hash, tag, or label sequence); record the layers tried and park until a new artifact or hint appears.
