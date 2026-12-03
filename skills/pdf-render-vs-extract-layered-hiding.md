---
id: pdf-render-vs-extract-layered-hiding
name: pdf-render-vs-extract-layered-hiding
status: library
category: forensics
phase: analysis
tags: [pdf, tounicode, differences, optional-content, ocg, incremental-update, redaction, metadata-decoy]
conditions_tested:
  - "Single-page PDF 1.7 (~7 KB) with one incremental update; uncompressed content streams; fragments hidden by font encoding mismatch, default-OFF optional content group, and an earlier revision under a black redaction rectangle."
  - "Python 3 regex over raw bytes, pdfinfo, pdftotext, pdftoppm (poppler)."
limitations:
  - "Streams were not Flate-compressed in the tested file; compressed streams need qpdf --qdf or pikepdf to decode before regexing."
  - "Regexes in the tested script were tuned to one generator's content-stream layout; re-derive per file."
  - "Not tested: encrypted PDFs, object streams / xref streams hiding old revisions, form-field or annotation hiding, CID fonts with CIDToGIDMap tricks."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: [T1027, T1564]
---

## Trigger

A PDF puzzle says "what you see is not what is there" or similar, text
extraction gives different content than the rendered page, the file has
more than one `%%EOF`, and/or `pdfinfo` metadata (Keywords, Subject) conveniently
contains a flag-shaped string.

### Fast applicability check

```bash
grep -a -c '%%EOF' "$PDF"                       # >1 means incremental updates
grep -a -o '/OCProperties.\{0,120\}' "$PDF"     # optional content config
grep -a -c '/ToUnicode' "$PDF"; grep -a -c '/Differences' "$PDF"
pdfinfo "$PDF" | grep -i -E 'keywords|subject|title'
pdftotext "$PDF" - | head; pdftoppm -r 150 -png "$PDF" $OUT/render
```

**Positive signal:** more than one EOF, `/OCProperties` with `/OFF`, a font with
both `/Differences` and `/ToUnicode`, or pdftotext output that disagrees with
the rendered PNG.
**Negative signal:** one EOF, no OCGs, extraction equals the render.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Local file |
| Network position | None |
| Tools required | poppler-utils (pdfinfo, pdftotext, pdftoppm), Python 3; optionally qpdf/pikepdf |
| Credentials | None |

## Procedure

### Step 1: Treat metadata strings as decoys until proven

Record `/Info` values but do not submit them; flag-shaped strings in
Keywords/Subject are bait unless the rest of the file corroborates them.

### Step 2: Compare render and extraction

```bash
pdftoppm -r 150 -png "$PDF" $OUT/render ; pdftotext -layout "$PDF" $OUT/extract.txt
```

Read the PNG (the render is truth for what a viewer shows). A mismatch means a
font encoding trick.

### Step 3: Decode the real glyphs from /Differences

For a font with `/Encoding << /Differences [start /glyph1 /glyph2 ...] >>`, the
content stream bytes map to glyph names, not to the `/ToUnicode` text. Convert
glyph names (`four`->`4`, `underscore`->`_`, ...) in code order.

```python
enc = re.search(rb"/Differences\s*\[(.*?)\]", data, re.S).group(1).split()
text = "".join(NAME_TO_CHAR.get(g.decode().lstrip("/"), g.decode().lstrip("/")) for g in enc[1:])
```

Do not use `/ToUnicode` as truth; it is only the extractor's view.

### Step 4: Reveal optional content groups that default OFF

Find marked-content blocks and the OCG configuration:

```bash
grep -a -o '/OC /[A-Za-z0-9]* BDC.\{0,200\}' "$PDF"   # content wrapped in BDC..EMC
grep -a -o '/OCProperties.*' "$PDF" | head -c 400      # /D << /OFF [ n 0 R ] >>
```

Content inside an OFF group is still in the stream; extract the text operands
(`(...) Tj`) from the `BDC ... EMC` block. Rendering with the group forced on
(e.g. pikepdf/mupdf OCG toggle) is an alternative.

### Step 5: Recover earlier revisions under a redaction

```bash
grep -a -b -o -E '%%EOF|startxref|/Prev [0-9]+' "$PDF"
```

Each `/Prev` is an older xref section. The old object body is still in the file
before the update. Iterate all `N 0 obj ... endobj` matches (not a parser that
resolves only the latest xref) and select the earlier stream of the object that
the later revision overwrote with a filled rectangle (`rg ... re f`).
Alternatively truncate at the earlier `%%EOF` and open it:

```bash
head -c $((EOF_OFFSET+5)) "$PDF" > $OUT/rev1.pdf && pdftotext $OUT/rev1.pdf -
```

### Step 6: Assemble parts in the order the document labels them

Join fragments by the on-page numbering (1/n, 2/n, ...), not by file order.

## Expected success signal

Each fragment is recovered from a different layer, labels are consecutive, and
the assembled value is wrapped in the expected flag format or reads as coherent text.

## Verification

```bash
pdftoppm -r 150 -png "$PDF" $OUT/check   # visually confirm fragment 1 equals Differences-decoded text
grep -a -c "$FRAG3" "$PDF"               # fragment 3 exists only in the older revision bytes
```

**Confirmed when:** fragment 1 matches the rendered glyphs (not the ToUnicode
text), fragment 2 sits inside an OFF OCG block, and fragment 3 occurs in a
stream that the final revision paints over.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| qpdf | `qpdf --qdf --object-streams=disable "$PDF" $OUT/x.pdf` | Decompresses streams, easier to grep |
| pikepdf/mutool | `mutool show "$PDF" trailer; mutool clean -d` | Inspect objects; toggle OCGs |
| pdf-parser.py | `pdf-parser.py -a "$PDF"` | Lists objects by revision |
| OCR the render | `tesseract $OUT/render-1.png -` | Cross-check fragment 1 against the visible glyphs |

## Known false positives

- `/Keywords`-style metadata that looks like a finished flag is the decoy.
- `/ToUnicode` text (what copy/paste and pdftotext show) can be a deliberate decoy for the rendered glyphs.
- Black rectangle and "REDACTED" text in the final revision are cosmetic; the underlying data may remain in the older revision.

## Failures

- Parsers that follow only the newest xref never show the older object; regex over raw bytes or truncation at the earlier EOF is needed.
- When streams are Flate-compressed, raw-byte regexes silently find nothing; decompress first.

## Stop conditions

Stop after two layers fail to yield a candidate that passes the independent check (hash, tag, or label sequence); record the layers tried and park until a new artifact or hint appears.
