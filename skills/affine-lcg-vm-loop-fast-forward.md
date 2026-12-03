---
id: affine-lcg-vm-loop-fast-forward
name: affine-lcg-vm-loop-fast-forward
status: library
category: misc
phase: analysis
tags: [vm, interpreter, lcg, affine-map, loop-optimization, reversing]
conditions_tested:
  - "Text-VM ISA with u32 wrapping registers, 45 x 4,000,000,007-iteration inner loop; literal interpreter used only for the provided self-test."
limitations:
  - "Applies to a single live register updated by x -> a*x + c (mod m). Multiple live registers need matrix exponentiation of the linear system."
  - "Data-dependent branches, table lookups, or memory writes inside the hot loop break the pure-affine assumption."
  - "Loop counts must be known statically (or derivable); otherwise cycle detection is the fallback."
targets_validated_on: 1
last_verified: 2026-12-03
---

## Trigger

A VM, bytecode, or obfuscated-program challenge contains a hot loop of the
form

```text
loop:
    MUL   R0, A
    ADDI  R0, C
    ...        ; writes to registers that are never read later
    DEC   R2
    JNZ   R2, loop
```

with a loop count in the 10^9–10^12 range, and the only value consumed after
the loop is `R0` (or an output derived from it). Running the interpreter
literally is impractical, but the loop is an affine map modulo the register
width.

### Fast applicability check

Parse or disassemble the loop body and check:

1. The destination register is updated only by `MUL Rd, imm` and
   `ADDI Rd, imm` (equivalently `x = a*x + c`).
2. The counter is decremented and tested, with no other exit condition.
3. Every other register written in the loop is dead after the loop — not read
   by output, branches, or later arithmetic that matters.

**Positive signal:** the loop reduces to `f(x) = a*x + c (mod 2^k)` plus a
counter.

**Negative signal:** the loop reads a data table indexed by the evolving
register, has a data-dependent branch, or keeps a second live accumulator that
feeds the output.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Local artifact (VM spec, bytecode, binary) |
| Network position | None required |
| Tools required | Python 3 (or any big-int language) |
| Credentials | None |

## Procedure

### Step 1: Build and validate the literal machine

Implement the ISA exactly as specified, including wrapping arithmetic, shift
masking, and modulo data indexing. Run the provided self-test before touching
the real program.

```bash
python3 solve.py            # selftest must match selftest.expected exactly
```

**Expected output pattern:**

```text
selftest: OK <hex> expected <hex>
```

Do not continue until the self-test matches; an off-by-one in `DEC`/`JNZ`
semantics changes the iteration count.

### Step 2: Extract the affine parameters and loop count

Read `a`, `c`, `N`, and the modulus from the parsed instruction stream (or
from the binary's constants). For a `DEC`/`JNZ` loop, `R2 = N` followed by
body, `DEC`, `JNZ` executes the body exactly `N` times.

```python
a = 0x........   # MUL immediate
c = 0x........   # ADDI immediate
n = 0x........   # SET R2, N
mask = (1 << 32) - 1
```

### Step 3: Fast-forward with affine exponentiation

Represent the map `x -> A*x + B` as the pair `(A, B)`. Composition is

```text
compose((A1,B1), (A2,B2)) = (A1*A2, A1*B2 + B1)  (mod 2^k)
```

and binary exponentiation gives `f^N` in `O(log N)`:

```python
def affine_pow(x, a, c, n, mask):
    acc_a, acc_b = 1, 0          # accumulated map
    pow_a, pow_b = a, c          # f^(2^k)
    while n:
        if n & 1:
            acc_a, acc_b = (pow_a * acc_a) & mask, (pow_a * acc_b + pow_b) & mask
        pow_a, pow_b = (pow_a * pow_a) & mask, (pow_a * pow_b + pow_b) & mask
        n >>= 1
    return (acc_a * x + acc_b) & mask
```

### Step 4: Validate the shortcut

Before trusting the big run, compare `affine_pow` with literal iteration for
small `n` and several seeds. If the program has an outer loop that feeds the
previous result into the next round, apply `affine_pow` once per round and
keep the state.

```python
for seed, steps in [(0, 0), (1, 1), (0xDEADBEEF, 1000)]:
    literal = seed
    for _ in range(steps):
        literal = (literal * a + c) & mask
    assert affine_pow(seed, a, c, steps, mask) == literal
```

### Step 5: Decode the output

Apply the post-loop operations (`SHR`, `LDB`, `XOR`, `OUT`, etc.) exactly as
the literal interpreter would, and collect the output bytes.

## Expected success signal

The fast-forwarded run completes in milliseconds, the output is stable across
repeated runs, and it is printable text in the expected flag/format shape.
The self-test still passes with the same interpreter.

## Verification

Two independent checks:

```bash
# 1. literal interpreter matches the supplied self-test
python3 solve.py

# 2. fast-forward equals literal iteration on small inputs (inside solve.py)
#    and the decoded output is human-readable
```

**Confirmed when:** the self-test bytes match, the affine check assertion
passes, and the decoded output is the challenge's flag/message.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| C compiled literal loop | `gcc -O3 loop.c` | ~10^11 iterations is minutes-to-hours; only if the shortcut is blocked |
| Cycle detection | Brent/Floyd on `f` | Works for any deterministic map, but finding the cycle may still take ~sqrt(period) steps |
| Matrix exponentiation | `[[a,c],[0,1]]^n` | Generalizes to several live registers updated linearly |
| Symbolic execution | angr/Z3 | Heavy for 10^11 iterations; useful only to recover the loop's closed form |

## Known false positives

- Forgetting that `DEC`/`JNZ` executes the body `N` times, not `N-1` or `N+1`,
  silently shifts the state.
- Computing the affine map but then applying the post-loop `SHR` to the wrong
  register (e.g. a copy taken before the loop).
- Assuming a register is dead when it is read by a later outer-loop round.
- Using a signed shift or failing to mask after multiplication in a language
  without fixed-width integers.

## Failures

- A loop with a second live accumulator that is later XORed into the output
  cannot be skipped by this single-register method; use matrix exponentiation
  over the full live state vector.
- If the multiplier is even the map is not invertible, but forward
  exponentiation still works — do not switch to an inverse-based method.
