---
id: wasm-verifier-constraint-solve-hkdf-gcm-receipt
name: wasm-verifier-constraint-solve-hkdf-gcm-receipt
status: library
category: misc
phase: analysis
tags: [wasm, html, hkdf, aes-gcm, hamiltonian-path, z3, constraint-solving, client-side-verifier]
conditions_tested:
  - "Single self-contained HTML page: base64 WASM module plus JSON blob (salt, iv, ciphertext) in a script tag; three rounds of 16-element permutations; Python 3 with wasmtime, cryptography and z3-solver."
limitations:
  - "Assumes the WASM is pure (no imports) and exposes reset/put/finalize/read style exports that can be driven from a host; modules needing JS imports need a stub import object."
  - "Key derivation layout (IKM framing, info string, AAD) is specific to the page; it must be read from the page JS, not assumed."
  - "Candidate enumeration is only tractable when per-round constraints prune a 16-element permutation space to a handful of candidates."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: []
---

## Trigger

A challenge ships one HTML file that "verifies you are human" or similar. It
contains a `<script type="application/json">` blob with base64 fields (WASM
module, salt, iv, ciphertext), DOM data attributes that encode a graph or
weights, and JS that calls `crypto.subtle` HKDF plus AES-GCM. The answer is
the decrypted receipt, not an interaction with the page. A second "legacy"
verification path in the same JS may exist and not decrypt (decoy).

### Fast applicability check

```bash
grep -oE 'application/json|WebAssembly|HKDF|AES-GCM|deriveKey|decrypt' "$HTML" | sort | uniq -c
```

**Positive signal:** WebAssembly instantiation plus HKDF and AES-GCM in the same page, with a JSON blob holding salt/iv/ciphertext.
**Negative signal:** No local ciphertext (the check is a server round trip); then the WASM cannot be validated offline.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | The HTML file only (offline) |
| Network position | none |
| Tools required | python3, wasmtime, cryptography, z3-solver, wasm-tools (or wabt `wasm2wat`) |
| Credentials | none |

## Procedure

### Step 1: Extract the blob, the WASM and the DOM-encoded inputs

```bash
python3 - <<'PY'
import re, json, base64, os
html = open(os.environ["HTML"]).read()
blob = json.loads(re.search(r'<script type="application/json" id="([^"]+)">(.*?)</script>', html, re.S).group(2))
open("$EVID/module.wasm", "wb").write(base64.b64decode(blob["<wasm_field>"]))
print({k: len(v) for k, v in blob.items() if isinstance(v, str)})
PY
wasm-tools print $EVID/module.wasm > $EVID/module.wat   # or: wasm2wat
grep -n '(export' $EVID/module.wat
```

Read the page JS for: how DOM attributes are decoded (usually an XOR/affine
de-obfuscation into node ids, weights, adjacency masks), which exports are
called in what order, the HKDF salt/info/IKM framing and the GCM AAD.

### Step 2: Reimplement the WASM checks in Python

Walk the `.wat` and write each check as a plain function: permutation
validity, weighted power sums mod a prime (`sum W[perm[p]] * (p+1)^k mod P`),
adjacency walks, magic-square line sums, low-bit masks, small-modulus
couplings between rounds. Validate the model against the real WASM on
random inputs (drive the exports with `wasmtime`) before trusting it.

### Step 3: Enumerate structured candidates, then prune with the other checks

For a round that must be a path in a graph, enumerate all Hamiltonian paths
by DFS (tens of paths for 16 nodes), keep those satisfying that round's
power sums. For later rounds, derive per-position allowed values from the
couplings to earlier rounds, then DFS or hand the whole system to z3.

```python
import z3
s = z3.Solver()
arr = [[z3.Int(f"a{r}_{i}") for i in range(16)] for r in range(3)]
# Distinct + 0<=v<16 per round, weighted-sum % P == target, adjacency Or(...),
# line sums, bit masks; use If-chains for table lookups arr->W[arr]
while s.check() == z3.sat:   # block each model to test uniqueness
    ...
```

Expect a unique solution per round; more than one means a check was modelled loosely.

### Step 4: Derive the key through the real WASM and let GCM confirm

```python
ex["r"](store)                                   # reset
for i, v in enumerate(trace): ex["p"](store, i, v)
# feed weights / masks at the offsets the JS uses, then finalize
ex["f"](store)
material = b"".join(struct.pack("<I", ex["k"](store, i)) for i in range(16))
key = HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)   # ikm/info exactly as in page JS
AESGCM(key).decrypt(iv, ct, aad)
```

The GCM tag is the oracle: a wrong candidate raises `InvalidTag`; the right
transcript yields readable plaintext. Try every surviving candidate.

### Step 5: Do not chase the legacy path

If the page also has a legacy/v1 verifier that does not decrypt after all its
candidates are tried, record it as a decoy and use the current-version path.

## Expected success signal

Exactly one transcript per round survives, and AES-GCM decryption returns
printable plaintext (the flag/receipt) with no tag error.

## Verification

Save the winning transcript and plaintext to `$EVID/final-trace.txt`; confirm
that flipping any one transcript element makes GCM decryption fail, and that
the recovered per-round candidates match the model counts from Step 3.

## Alternative approaches

- Run the page in a headless browser and brute force through the UI: slow, and the search space needs the pruning above anyway.
- Symbolic execution of the WASM (e.g. Manticore-style tooling) instead of hand-modelling: viable when checks are not easily readable.

## Known false positives

- A transcript that satisfies the modelled checks but fails GCM means a model error or wrong IKM/info framing, not a second valid answer.
- The legacy path may "verify" partial constraints without ever decrypting.

## Failures

- Enumerating all permutations of a round without graph or moment pruning is infeasible; prune first.
- Using JS-side framing guessed from the DOM instead of the actual `HKDF` call (length prefixes, NUL separators, version byte) silently fails the tag; copy it byte for byte.

## Stop conditions

- No surviving candidate after the model is validated against the real WASM: the model is wrong, re-read the disassembly rather than widening the search.
- GCM fails for every candidate with the framing copied byte for byte from the page JS: the key material export order is wrong; stop and re-trace the JS.
