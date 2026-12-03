---
id: overlay-registration-homography-subset-match-gcm-oracle
name: overlay-registration-homography-subset-match-gcm-oracle
status: library
category: forensics
phase: analysis
tags: [image-registration, homography, fiducials, subset-matching, aes-gcm, vba, docm, content-controls, key-derivation]
conditions_tested:
  - "Word .docm with VBA that builds a manifest from content controls and a receipt file (magic + 12-byte nonce + AES-256-GCM ciphertext); two raster overlay images each rotated/skewed relative to a master template image in the same document, 32 rows, 4 choices per row."
  - "Python 3 with numpy, scipy.ndimage, Pillow, cryptography; oletools olevba for static VBA reading."
limitations:
  - "Pixel coordinates, thresholds (ink < 120 for punches, < 140 for box ink, base + 25), grid pitch and fiducial size were tuned to the one image set; re-measure per set."
  - "The warp used exactly four fiducials identified by their dot counts; fewer or unlabeled fiducials need feature matching (e.g. OpenCV ORB + RANSAC), not tested."
  - "The matching was solved by exhaustive backtracking with unique perfect matching; ambiguous matchings need extra constraints."
  - "VBA was read statically, never executed."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: [T1140, T1027]
---

## Trigger

A document with VBA computes a key from user selections (content controls,
form fields) that are not filled in, and ships a ciphertext "receipt". The
selections are recoverable only from physical-style evidence: overlay or copy
images (scanned strips, duplicate-form copies) that show partial marks and a hole /
punch pattern, plus a master template image. Per-item answers must be inferred
by lining the overlays up with the template.

### Fast applicability check

```bash
olevba "$DOCM" 2>/dev/null | grep -n -E 'Function|SHA|Hash|Manifest|ContentControl|Tag'
unzip -l "$DOCM" | grep -E 'media/|vbaProject'
xxd -l 24 "$RECEIPT"       # magic + 12-byte nonce, then ciphertext
```

**Positive signal:** VBA that loops over content controls and builds a
deterministic text manifest, a hash constant/context string, and a receipt with a
magic header; plus several images of the same form.
**Negative signal:** the selections are stored in document.xml values already
(read them directly).

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Local artifacts |
| Network position | None |
| Tools required | olevba, Python 3 with numpy, scipy, Pillow, cryptography |
| Credentials | None |

## Procedure

### Step 1: Read the VBA statically and reimplement the key schedule

```bash
olevba "$DOCM" > $EVID/olevba.txt
```

Record: how the manifest lines are formatted, the sort key, the hash context
string / prefix, KDF (SHA256 of prefix+manifest), the receipt layout (magic,
nonce size) and the AES mode and AAD. Reimplement in Python:

```python
tags = re.findall(r'w:tag w:val="PREFIX-(\d+)"', document_xml)    # document order
rows = sorted((int(t), l) for t, l in zip(tags, letters))
manifest = "\n".join(f"{i:03d}={l}" for i, l in rows)
key = hashlib.sha256((CONTEXT + manifest).encode()).digest()
pt = AESGCM(key).decrypt(blob[4:16], blob[16:], blob[:4])
```

Check which index (document order versus id) maps a line to a tag; the mapping
affects the manifest.

### Step 2: Extract the master template and quantify its marks

Pull the template from `word/media/`. Find the per-row grid of punch positions
(left and right slots) and choice boxes; the tested layout was symmetric about
a vertical axis, which is what makes 180-degree rotation detectable. Save per-row bit vectors.

### Step 3: Register every overlay to the master

Locate fiducials (dark squares, size-filtered by connected components) and
identify each by its interior dot count; solve a homography from four
correspondences and warp with PIL's PERSPECTIVE transform (note PIL maps output
to input coordinates, so solve master -> overlay).

```bash
python3 fiducials.py "$MASTER" "$OVERLAY"          # prints (x, y, dotcount)
python3 warp.py "$MASTER" "$OVERLAY" $OUT/warped.png
```

An overlay may be rotated 180 degrees as a whole; the numbered fiducials still
pair up correctly.

### Step 4: Extract per-strip features from the warped overlays

For every row sample the punch slots (min intensity over a small window to
absorb residual misregistration) and the choice boxes (count dark pixels in a
box-sized window, shifted +/-3 px). Output JSON per image.

### Step 5: Match strips to master rows by punch-subset

A strip's punches must be a subset of the master row's punches. Also allow the
strip rotated 180 degrees: swap left/right and map choices A<->D, B<->C.
Enumerate perfect matchings by backtracking; a unique matching is the success
condition.

### Step 6: Intersect marks across overlays

For each master row, the set of marked boxes on each matched strip is mapped
back to master orientation and intersected across overlays. Expect exactly one
letter per row; rows with 0 or >1 letters mean mis-registration or a wrong matching.

### Step 7: Decrypt with GCM as the oracle

Feed the 32 letters to the Step 1 implementation. A successful GCM tag
verification proves the whole chain; any single wrong letter fails.

## Expected success signal

Each overlay yields a unique perfect matching, every row's intersection is a
single letter, and AES-GCM decrypts without an `InvalidTag` exception.

## Verification

```bash
python3 decrypt.py $DOC_XML $RECEIPT "$LETTERS"     # prints plaintext only if the tag verifies
```

**Confirmed when:** the AEAD tag verifies and plaintext is readable. Because
GCM authenticates, a wrong letter cannot produce a false positive.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| OpenCV | `cv2.findHomography` with ORB features + RANSAC | Use when fiducials are unlabeled; not tested here |
| Brute-force the key | try 4^N letter combos | Infeasible for 32 rows; use image evidence |
| Manual overlay | stack warped images with 50% alpha in GIMP | Quick sanity check of registration |

## Known false positives

- Overlay and master looking aligned by eye while punches disagree by one slot; the subset test is stricter than visual overlap.
- A strip matching several rows when the subset test is the only filter; require a full perfect matching, not per-row best.
- Forgetting the 180-degree swap makes some rows appear unmatched or matched with swapped letters (A<->D, B<->C).
- Using the line number instead of the document-order tag index in the manifest.

## Failures

- Thresholds that work on one scan fail on another; if rows give ambiguous
  letters, print per-box ink counts instead of tightening thresholds.
- Treating the first matching found as unique without counting solutions can
  hide an ambiguity; the tested script printed the number of perfect matchings.

## Stop conditions

Stop after two layers fail to yield a candidate that passes the independent check (hash, tag, or label sequence); record the layers tried and park until a new artifact or hint appears.
