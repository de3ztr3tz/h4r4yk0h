---
id: tape-replay-log-address-recovery-xor-parity-rebuild
name: tape-replay-log-address-recovery-xor-parity-rebuild
status: library
category: forensics
phase: analysis
tags: [tape, raid, xor-parity, crc32, log-replay, data-recovery, carving]
conditions_tested:
  - "Two pass images (forward and reverse) of fixed-size records (512 data bytes + CRC-32 LE source check word) plus a text drive log of strobe/encoder/sync/overrun events; stripes of 8 data columns + 1 XOR parity column; one block bad in both passes; output was a tar verified by a sha256 manifest inside it."
limitations:
  - "Record size, stripe width, CRC position and log grammar (S, E, ENCODER_OFF, SYNC, FIFO_OVERRUN) are from one device description; read the supplied device card and adapt."
  - "Only one unrecoverable block per stripe was tested (single-erasure XOR). Two bad blocks in one stripe cannot be rebuilt by XOR alone."
  - "Placement of records written while motion logging was off relied on check-word matches to the other pass plus motion constraints; records unique to one pass in a long blind span may stay ambiguous."
  - "Only XOR parity was seen; Reed-Solomon/Q parity (RAID 6) is untested."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: []
---

## Trigger

You are given raw acquisition images from a sequential medium (tape, drive tap)
together with a text log of controller events, a note that the transport
"lost position", and records that carry their own source check word. Signs:
image size is an exact multiple of a record size; a per-record CRC-32 that
fails for a few records; a documented stripe layout with a parity column;
event words such as strobe, encoder/step, sync, overrun.

### Fast applicability check

```bash
python3 - <<'PY'
import struct,zlib
REC=$REC_SIZE; D=$DATA_LEN
b=open("$IMG","rb").read(); n=len(b)//REC
bad=sum(zlib.crc32(b[i*REC:i*REC+D])!=struct.unpack('<I',b[i*REC+D:(i+1)*REC])[0] for i in range(n))
print(len(b)%REC, n, 'bad', bad)
PY
```

**Positive signal:** remainder 0, most CRCs match, a few do not.
**Negative signal:** CRC never matches at any plausible record size/offset
(wrong layout, or encrypted/compressed container).

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Local files (images, drive log, device card) |
| Network position | None |
| Tools required | Python 3 (zlib, struct, tarfile) |
| Credentials | None |

## Procedure

### Step 1: Read the device card for the log grammar and layout

Extract: record size, CRC variant and byte order, whether a strobe steps the
address, sign convention of motion events (relative to pass direction), what
motion-logging-off allows (per-strobe step range), what overrun does (replays
the previous record including its check word), the stripe layout
(`D0..Dn-1 P` repeated), padding rule, and any worked example.

### Step 2: Replay each pass to assign an absolute block address per record

State per pass: `loc` (initial address from the pass header), `dir`. Strobe
appends the next image record at `loc` (flag it duplicate if the previous
event was an overrun and discard it); motion event `loc += value*dir`;
logging-off makes following strobes unaddressed; sync sets `loc` to the
absolute address of the next strobe.

```python
for t in events:
    if t[0] == 'S':  seq.append((idx, None if off else loc, 'R' if rep else 'S')); idx += 1; rep = False
    elif t[0] == 'E' and loc is not None: loc += int(t[1], 16) * DIR
    elif t[0] == 'ENCODER_OFF': off = True
    elif t[0] == 'SYNC': off = False; loc = int(t[1].split('=')[1], 16)
    elif t[0] == 'FIFO_OVERRUN': rep = True
```

Keep the recorded check word of every record even when the data CRC fails.
Reproduce the device card's worked example before trusting the replay.

### Step 3: Merge passes by address; resolve unaddressed records by check word

Build `addr -> {candidates}` from both passes. For unaddressed records, look
up their check word among check words of addressed records in the other pass
(a source CRC identifies the block). Records seen in only one pass: choose the
address allowed by the motion constraint from neighbours, then confirm in
Step 5. Report any check-word conflict at one address.

### Step 4: Choose the good copy per address

Keep a candidate whose recomputed CRC-32 equals its check word. If none exists
mark the block bad but remember its expected check word.

### Step 5: Rebuild bad blocks from stripe parity and validate

XOR the other blocks of the stripe (parity included). Accept only if the
result's CRC-32 equals the remembered check word. Then verify every stripe
XORs to zero.

```python
x = bytearray(DATA)
for b in range(s, s + STRIPE):
    if b != a: x = bytearray(p ^ q for p, q in zip(x, blk[b]))
assert zlib.crc32(bytes(x)) in want[a]
```

### Step 6: Drop parity blocks, concatenate, open the container

```python
host = b''.join(blk[a] for a in range(maxa + 1) if a % STRIPE != STRIPE - 1)
open(OUT, 'wb').write(host)
```

```bash
tar tvf $OUT                       # tolerates trailing zero padding
```

## Expected success signal

No missing addresses, every bad block repaired with a matching check word, all
stripes XOR to zero, and the output opens as the documented container.

## Verification

```bash
tar xf $OUT -C $DIR && sha256sum $DIR/<file> && cat $DIR/<manifest>
```

**Confirmed when:** the sha256 of the recovered file equals the hash in the
manifest shipped inside the same container.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| Manual per-address merge | `dd` plus Python | Same method; the log replay is still needed for addresses |
| mdadm-style assembly | n/a | Only if images are already address-ordered, which raw pass logs are not |

## Known false positives

- A strobe after FIFO overrun duplicates the previous record: its CRC is valid
  but the address is wrong if it is not discarded.
- A valid CRC at the wrong address is a correct block in the wrong place;
  address errors are caught by parity and container parsing, not by CRC alone.
- Check words are the source CRC and are preserved on marginal reads: a failing
  data CRC does not make the check word wrong.

## Failures

| Symptom | Cause | Workaround |
|---|---|---|
| Stripe parity fails after rebuild | A record placed at a neighbouring address | Re-examine blind-span placements; try the other allowed motion offsets, keep the one where parity and CRCs agree |
| Rebuilt block CRC mismatch | Second bad block in the stripe or a misplaced block | XOR needs all other blocks correct; fix placements first |
| Addresses off by one everywhere | Strobe stepping or motion sign convention misread | Re-test against the device card's worked example |

## Stop conditions

- Two or more blocks in one stripe have no good copy in either pass and check
  words cannot place them.
- The device card's grammar cannot reproduce its own worked example.

## References

- Related: [[saleae-logic-can-log-replay]]

## Evidence

Evidence is recorded in the learning review: an offline rerun printing the
parity repair and the matching manifest hash.
