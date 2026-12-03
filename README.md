# h4r4yk0h

Techniques learned during Raijin CTF 2026. Each skill is generalised (no
challenge names, flags or hosts) and follows a fixed format: trigger and fast
applicability check, prerequisites, parameterised procedure, verification,
known false positives and failures.

## Pwn

| Skill | Summary |
|---|---|
| [separator-store-off-by-one-route-byte-spill](skills/separator-store-off-by-one-route-byte-spill.md) | `end+1 <= LIMIT` check around a 16-bit separator store lets the second byte flip an adjacent control byte; field-length engineering lands it exactly |
| [non-pie-ret2win-align-got-fflush-system-pivot](skills/non-pie-ret2win-align-got-fflush-system-pivot.md) | Ret2win with `ret` alignment, then gadget-poor RCE: stage over the GOT, `fflush@got = system`, `stdout` = command |
| [oob-struct-table-index-alias-length-and-hook](skills/oob-struct-table-index-alias-length-and-hook.md) | Upper-bound-only table index aliases a length field (over-read leaks PIE) and a hook pointer (redirect to internal function) |

## Reversing / misc

| Skill | Summary |
|---|---|
| [affine-lcg-vm-loop-fast-forward](skills/affine-lcg-vm-loop-fast-forward.md) | Fast-forward a VM hot loop `x -> a*x + c (mod 2^k)` in O(log N) |
| [wasm-verifier-constraint-solve-hkdf-gcm-receipt](skills/wasm-verifier-constraint-solve-hkdf-gcm-receipt.md) | Reimplement an embedded WASM verifier, solve its constraints, derive the HKDF key; the GCM tag is the oracle |

## Web / mobile

| Skill | Summary |
|---|---|
| [client-proof-dynamic-flag-fragment](skills/client-proof-dynamic-flag-fragment.md) | A client-side proof the server never validates can still be the missing middle of a dynamic flag |

## Document forensics

| Skill | Summary |
|---|---|
| [ooxml-workbook-layered-hidden-shares-manifest-key](skills/ooxml-workbook-layered-hidden-shares-manifest-key.md) | Secret shares hidden across phonetic runs, colour-split comments, veryHidden-sheet VBA and customXml AES; manifest-ordered hash key |
| [pdf-render-vs-extract-layered-hiding](skills/pdf-render-vs-extract-layered-hiding.md) | `/Differences` vs `/ToUnicode` mismatch, default-OFF optional content, redacted earlier incremental revision |
| [overlay-registration-homography-subset-match-gcm-oracle](skills/overlay-registration-homography-subset-match-gcm-oracle.md) | Register overlay images to a template via fiducials + homography, match punch subsets, decrypt a VBA-keyed GCM receipt |

## Signal / storage forensics

| Skill | Summary |
|---|---|
| [rtp-return-leg-delay-residual-position-stego](skills/rtp-return-leg-delay-residual-position-stego.md) | Rebuild RTP legs, subtract the delayed echo; sparse residual mark positions carry symbols |
| [tape-replay-log-address-recovery-xor-parity-rebuild](skills/tape-replay-log-address-recovery-xor-parity-rebuild.md) | Replay a drive log to place CRC'd records, drop replay duplicates, rebuild bad blocks by stripe XOR parity |
| [gf257-reed-solomon-spool-berlekamp-welch-decode](skills/gf257-reed-solomon-spool-berlekamp-welch-decode.md) | Decode GF(257) point-evaluation Reed-Solomon records with Berlekamp-Welch (decoding layer only) |

## DFIR

| Skill | Summary |
|---|---|
| [windows-rid-tracking-signed-closeout-logon-forensics](skills/windows-rid-tracking-signed-closeout-logon-forensics.md) | Track accounts by RID across 4732/4726/4781/4733, verify a signed closeout, pick the first LogonType 10 for the surviving SID |
