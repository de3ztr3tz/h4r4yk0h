---
id: gf257-reed-solomon-spool-berlekamp-welch-decode
name: gf257-reed-solomon-spool-berlekamp-welch-decode
status: library
category: crypto
phase: analysis
tags: [reed-solomon, berlekamp-welch, gf-257, error-correction, encoding, container-decode]
conditions_tested:
  - "Hex 'spool' blobs from a network service: u16 little-endian symbols in GF(257), records of 80 symbols = 40 (x,y) points, deg-25 polynomial (k=26), exactly 7 corrupted points per record; 247 of 247 captured spools (822+ records in a 47-spool subset plus 200 bulk spools) decoded with 0 failures."
  - "Two sibling services with different record geometry decoded by the same method with parameters changed (points/record, k, error count, rotation)."
limitations:
  - "Covers ONLY the error-correcting container layer. The overall challenge answer built on the decoded payload was NOT recovered; this skill does not provide it, and nothing here shows how the decoded fields map to the answer."
  - "Parameters (record length, k, e, rotation) were found by search per service; no general auto-detector was written beyond trying (k, e) with 2e+k = points."
  - "Only prime field 257 with 16-bit little-endian symbols seen. Other fields/byte orders are untested."
  - "Message symbol 256 cannot be a byte; observed messages never contained it."
  - "Error positions and magnitudes looked uniform; a covert channel in them was not found, which is not proof there is none."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: []
---

## Trigger

A service or file hands you a long hex string (a "spool", "frame dump",
"telemetry") whose length is a multiple of 2 bytes, whose 16-bit values never
exceed 256, and which looks random. Max value exactly 256 with no 257+ values
points at GF(257). Even-length records suggest (x, y) pairs where x values are
distinct and non-zero within a record.

### Fast applicability check

```python
v = [int.from_bytes(b[i:i+2], 'little') for i in range(0, len(b), 2)]
print(max(v), len(v), [len(set(v[r*REC:(r+1)*REC:2])) for r in range(3)])
```

**Positive signal:** `max(v) == 256`, and within one record every even-index
value (x) is distinct and non-zero.
**Negative signal:** values above 256, or repeated x within a record.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | The captured blob(s) only (offline) |
| Network position | None for decoding |
| Tools required | Python 3 (pure integer arithmetic) |
| Credentials | None |

## Procedure

### Step 1: Parse symbols and find the record geometry

```python
def symbols(hexstr):
    b = bytes.fromhex(hexstr)
    return [b[i] | (b[i+1] << 8) for i in range(0, len(b), 2)]
```

Total symbols = records * `REC`; points per record `N = REC/2`. Candidates:
`REC` divides the length; search `(k, e)` with `2*e + k = N`. Choose by
decoding one record and requiring that the number of mismatching points is
exactly `e` and the quotient has zero remainder.

### Step 2: Berlekamp-Welch over GF(257)

Unknowns: `Q` (degree < k+e) and monic error locator `E` (degree e). For each
point `Q(x) = y*E(x)`; solve the linear system mod 257, then `f = Q / E`.
Reject the record if the system is inconsistent or the remainder is nonzero.

```python
P = 257
def berlekamp_welch(pts, k, e):
    A, b = [], []
    for x, y in pts:
        A.append([pow(x, j, P) for j in range(k+e)] + [(-y*pow(x, j, P)) % P for j in range(e)])
        b.append(y * pow(x, e, P) % P)
    s = solve_mod_p(A, b)          # Gauss-Jordan mod P; return None if inconsistent
    if s is None: return None
    f, rem = polydiv(s[:k+e], s[k+e:] + [1])
    return None if any(rem) else (f + [0]*k)[:k]
```

### Step 3: Rebuild the message from coefficients

Each record's message chunk is the coefficient list rotated by `ROT`
(`f[ROT:] + f[:ROT]`); concatenate chunks across records. Find `ROT` by trying
all values and keeping the one where the first two bytes form a plausible
little-endian length and the following bytes parse (JSON, text).

```python
msg = []
for r in range(len(v) // REC):
    pts = [(v[r*REC+i], v[r*REC+i+1]) for i in range(0, REC, 2)]
    f = berlekamp_welch(pts, K, E)
    assert f is not None, r
    msg += f[ROT:] + f[:ROT]
b = bytes(m % 256 for m in msg)           # assert all m < 256 first
n = int.from_bytes(b[:2], 'little'); payload = b[2:2+n]
```

### Step 4: Parse the inner structure

Observed layout: `u16le len | JSON | u16le table_len | table of <4H entries |
zero pad`. Decode by trying that, then fall back to inspecting the raw bytes.

### Step 5: Cross-check on more samples

Decode every capture you hold; all should decode with the same parameters.
Also confirm corrupted-point count equals `e` for each record.

## Expected success signal

Every record decodes (no `None`, zero remainder), the decoded error count is
`e`, and concatenated bytes form a length-prefixed, parseable structure.

## Verification

```bash
python3 decode_spool.py $SPOOL_FILE_OR_HEX
```

**Confirmed when:** the first record's polynomial re-evaluates to the received
y at all but exactly `e` points, and the concatenated payload parses as the
expected JSON without errors across all spools you hold.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| Sage | `codes.GeneralizedReedSolomonCode(GF(257).list()[1:], k).decode_to_message(w)` | Easier with k-search; needs Sage |
| Lagrange + brute subset | try all (N choose e) subsets | Only for tiny e |
| Gao/Welch via `galois` | `galois.ReedSolomon` | Needs prime-field support for GF(257) which standard RS libs (GF(2^m)) lack |

## Known false positives

- A consistent system with remainder 0 can still be a wrong `(k, e)` choice if
  `e` over-estimates the true errors; count actual mismatches.
- Message symbol 256 fits a field element but not a byte; a `% 256` hides it.
- Decoding succeeding does not mean the payload is the answer: in the
  originating case the decoded fields were derivable but the submission format
  was not found.

## Failures

| Symptom | Cause | Workaround |
|---|---|---|
| Inconsistent linear system | Wrong `k`/`e`, or more than `e` errors | Re-search `(k, e)` with `2e + k = N`; ensure x is the even-index symbol |
| Decodes but garbage bytes | Wrong rotation or wrong coefficient order | Try every rotation; check little-endian length prefix |
| Slow decode | Pure-python Gauss for large systems | Fine for N <= ~60; use numpy/galois beyond |

## Stop conditions

- Not a codeword at any `(k, e)` (symbols are not points of a low-degree
  polynomial); treat as a different encoding.
- Decode is complete and the remaining question is the challenge's answer
  logic, which this skill does not cover.

## References

- Berlekamp-Welch decoding of Reed-Solomon codes
- Related: [[shamir-2adic-real-share-identification]]

## Evidence

Evidence is recorded in the learning review: offline decode runs over captured
spools showing 0 failures.
