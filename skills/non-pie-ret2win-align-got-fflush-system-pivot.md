---
id: non-pie-ret2win-align-got-fflush-system-pivot
name: non-pie-ret2win-align-got-fflush-system-pivot
status: library
category: pwn
phase: initial-access
tags: [pwn, ret2win, stack-alignment, rop, got-overwrite, stack-pivot, non-pie, no-canary]
conditions_tested:
  - "x86-64 Linux ELF, non-PIE, NX on, no stack canary, unstripped, glibc dynamic linking, lazy binding (partial RELRO); stack overflow via read() into a small stack buffer; tiny .text with no pop rdi/rsi/rdx gadgets; served over TCP from a per-session container."
limitations:
  - "Arbitrary-command part relied on a writable GOT (partial RELRO), lazy-binding PLT stubs, a stdout pointer in writable .bss next to the GOT, and a win function that does `fflush(stdout)` after system. Not tried with full RELRO."
  - "Command length was capped by the staging buffer (127 bytes in the tested layout)."
  - "All addresses in the examples are placeholders; every one must be re-derived from the binary."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: [T1190, T1203, T1059]
---

## Trigger

A non-PIE, no-canary binary reads far more bytes than its stack buffer holds
(`read(0, rbp-0x40, 0x100)`), and contains a function that already calls
`system("<fixed command>")` (a win function). Two sub-cases:

1. Straight ret2win: jump to the win function.
2. You want a different command (inspect filesystem, find a flag whose path
   is unknown) but the binary has no `pop rdi; ret` / `pop rsi` / `pop rdx`
   gadgets, only things like `pop rbp; ret`, `leave; ret`, and a read setup
   sequence.

### Fast applicability check

```bash
checksec --file=$BIN                         # No PIE, No canary, NX
objdump -d -M intel $BIN | grep -nE 'call.*<system@plt>|pop +(rdi|rsi|rdx)|pop +rbp|leave|ret$' | head -40
python3 -c "print(0x100-0x40)"               # bytes available beyond the buffer
```

**Positive signal:** a function calling `system@plt` with a constant string,
`read` count larger than the buffer, buffer reached via rbp.
**Negative signal:** canary present, PIE with no leak, or no existing
`system`/`execve` use at all (needs a libc leak, different technique).

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Anonymous TCP client (or local process) |
| Network position | Reachable service port of the live instance |
| Tools required | pwntools or raw sockets, objdump, gdb |
| Credentials | None |

## Procedure

### Step 1: Ret2win with an alignment `ret`

Offset = buffer size + 8 (saved rbp). Insert a bare `ret` gadget before the
win function so rsp is 16-byte aligned when `system` runs (otherwise glibc
movaps crashes).

```python
RET = $RET_GADGET; WIN = $WIN_FUNC
payload = b"A"*($BUF_SIZE+8) + p64(RET) + p64(WIN)
```

Wait for the prompt before sending so the service is blocked in `read()`.

**Expected output pattern:**
```
<win function banner>
<output of the hard-coded command>
```

### Step 2 (per-instance flags): always re-read from the live instance

If the container is per-session, a flag read from an older container may be
rejected on submission because the secret was regenerated. Re-run Step 1 on
the instance that is currently live and submit that value.

### Step 3 (optional): arbitrary command without argument gadgets

Use the overflow only to chain `read()` calls, reusing the function's own
`read(0, rbp-N, M)` setup block as a gadget: set rbp via the saved-rbp slot,
return to the read setup address, and the data lands at `rbp-N`.

- Stage A (stack): saved rbp = `STAGE_B_DEST + N`; return to `$READ_SETUP`
  to write Stage B over the GOT page; then chain a second read for Stage C
  into a high writable area; finish with `leave; ret` to pivot there.
- Stage B (over the GOT region, with the writable data you control):
  - restore entries that the overwrite clobbered (puts@got -> a harmless
    `pop rbp; ret`, system@got/read@got -> their PLT lazy-resolve stubs so
    they re-resolve),
  - `fflush@got = system@plt`,
  - the `stdout` pointer variable (in .bss) = address of your command string.
- Stage C (high stack, rsp-aligned): a couple of `ret` for alignment, then
  jump into the middle of the win function at the instruction that loads
  `stdout` into rdi and calls `fflush@plt`. That call now runs
  `system(<your command>)`.

```python
def stageB(): ... # struct.pack_into entries at GOT offsets read from `readelf -r`
def stageC(cmd): ... # RET, RET, MID_WIN_ADDR, then cmd bytes at $CMD_ADDR
```

Choose a high stack address so lazy resolution of `system` has room to run
(the dynamic linker uses a lot of stack; keep rsp well inside the writable
page, away from the GOT).

## Expected success signal

Step 1: the win function output. Step 3: output of your own command (for
example `id`) rather than the hard-coded one.

## Verification

```bash
python3 exploit.py $HOST $PORT                        # hard-coded command output
python3 rce.py $HOST $PORT 'id; ls -la /'             # your own command output
```

**Confirmed when:** `id` prints `uid=` for the service account and the
directory listing differs from anything the win function prints.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| ret2csu / pop gadgets | `ROPgadget --binary $BIN` | Preferred if argument-setting gadgets exist |
| Libc leak + one_gadget | `puts@plt(puts@got)` then ret2main | Needs a leak primitive and libc identification |
| `ret2dlresolve` | pwntools `Ret2dlresolvePayload` | For `system("$CMD")` without a libc leak when rdi is controllable |

## Known false positives

- A segfault inside `system` right after Step 1 without the alignment `ret` is
  the stack alignment issue, not a wrong offset.
- A flag accepted by the service output but rejected by the scoreboard is
  usually a stale instance, not a wrong exploit.
- Overwriting GOT entries and not restoring ones the program still calls
  (puts/read) crashes the chain before the command runs.

## Failures

- A command that exceeds the staging buffer is truncated; stage it in several
  `read` calls or use a short loader command.
- Stack too close to the GOT page makes the lazy resolver overwrite your
  staged data; keep Stage C well above it.

## Stop conditions

If Step 1 crashes at a verified correct offset with the alignment `ret`
present, stop and inspect with gdb (`bt`, rsp low nibble) rather than
varying padding.
