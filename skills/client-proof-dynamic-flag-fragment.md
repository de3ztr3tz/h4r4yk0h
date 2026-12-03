---
id: tp-2026-client-proof-fragment
name: client-proof-dynamic-flag-fragment
status: library
category: web
phase: exploitation
tags: [ctf, dynamic-flag, client-side-hash, proof, mobile-webview]
conditions_tested:
  - A CTF dynamic-flag web/mobile challenge where the client computes a non-cryptographic proof over a server-issued nonce and order, and the server does not reject a wrong proof.
limitations:
  - Only applies when the missing flag fragment is encoded in the proof (length/content must match).
  - Does not recover a random UUID middle that is independent of the nonce/order.
  - The proof algorithm and salt must be recoverable from client code.
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: []
---

## Trigger

A challenge page or mobile WebView computes a client-side proof such as
`mix(nonce + ":" + order + ":" + salt)` and sends it as a `p`/`proof` field,
but the server still accepts a deliberately wrong value. The flag is split into
parts, one part is returned by the server and one is rendered in the page, but
the middle is missing and its length matches the proof (for example 16 hex).

### Fast applicability check

Submit a valid-order attempt with a deliberately wrong proof value.

```bash
curl -sS -X POST "$TARGET/api/attempt" \
  -H 'Content-Type: application/json' \
  -d '{"nonce":"<valid-nonce>","p":"x","samples":[<valid-samples>]}'
```

**Positive signal:** the response is a success/part fragment despite the wrong
`p`, proving the proof is not a validation gate.
**Negative signal:** the response rejects the wrong proof or the middle is a
random value unrelated to the proof.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Anonymous or normal user |
| Network position | Access to the challenge instance |
| Tools required | HTTP client, ability to read client JavaScript or decompile the app |
| Credentials | None |

## Procedure

### Step 1: Recover the proof function and salt

Read the page's inline JavaScript or the app's WebView shim. Extract the proof
algorithm, the salt, and the field ordering.

```bash
curl -sS "$TARGET/" | grep -nE 'proof|salt|nonce|mix|fromCharCode|toString\(16\)'
```

**Expected output pattern:** a function that concatenates nonce, order and a
masked/static salt, then returns fixed-width hex.

### Step 2: Obtain a successful attempt and its nonce/order

Request a nonce, submit a valid gesture, and record the nonce, order and the
returned fragment.

```bash
curl -sS "$TARGET/api/nonce"
# use the returned nonce/order with a valid sample stream
curl -sS -X POST "$TARGET/api/attempt" \
  -H 'Content-Type: application/json' \
  -d '{"nonce":"<nonce>","p":"x","samples":[<valid-samples>]}'
```

**Expected output pattern:** `{"fragment":"<part1>","part":"1/..."}`.

### Step 3: Compute the proof and try it as the missing fragment

Implement the client proof exactly (including byte/character order and the salt),
then assemble the flag with the page-rendered part.

```bash
python3 - <<'PY'
# implement the extracted mix() and salt here
nonce = "<nonce>"
order = "<order>"
proof = mix(nonce + ":" + order + ":" + SALT, 0x811c9dc5) + mix(
    (nonce + ":" + order + ":" + SALT)[::-1], 0x1b873593)
print(proof)
PY
```

Try the full proof first, then fixed-width slices and the reverse-order input.
Submit each candidate.

```bash
python3 - <<'PY'
import json, urllib.request
flag = "PREFIX{" + part1 + proof + part3 + "}"
req = urllib.request.Request(
    "$PLATFORM/api/v1/challenges/attempt",
    data=json.dumps({"challenge_id": CHALLENGE_ID,
                     "submission": flag}).encode(),
    headers={"Authorization": "Token $TOKEN",
             "Content-Type": "application/json"})
print(urllib.request.urlopen(req).read().decode())
PY
```

**Expected output pattern:** `status: correct` or `already_solved`.

## Expected success signal

The full proof (or a fixed-width slice) concatenated between the known parts is
accepted by the platform. A random UUID middle will not be accepted.

## Verification

Re-query the challenge row and confirm the account solve.

```bash
curl -sS -H "Authorization: Token $TOKEN" \
  "$PLATFORM/api/v1/challenges/$CHALLENGE_ID" |
  grep -o '"solved_by_me":[a-z]*'
```

**Confirmed when:** `solved_by_me:true`.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| Browser devtools | copy the inline proof function | fastest when the page is readable |
| Decompiler (jadx/apktool) | inspect the WebView shim | for packaged mobile clients |

## Known false positives

- A wrong proof may be ignored for validation but not used as the flag middle;
  only a platform-accepted flag confirms the channel.
- A proof length matching the missing fragment is necessary but not sufficient.

## Failures

| Symptom | Cause | Workaround |
|---|---|---|
| Wrong `p` is rejected | The server does validate the proof | This channel does not apply |
| Proof does not match the middle | The flag middle is random, not proof-derived | Return to the server/env leak path |
| Salt differs | Client uses a masked/derived salt | Decode the mask and verify with a known-good proof |

## Stop conditions

- The server rejects wrong proofs and the challenge has no other client proof.
- The missing fragment is longer/shorter than the proof and no slice matches.
- Several proof orderings/slices fail and the challenge row remains unsolved.

## References

- Related skill: none.

## Evidence

- Single-target application: a mobile WebView CTF challenge where the server
  ignored the proof and the full 16-hex proof was the dynamic flag middle;
  platform returned `already_solved` with `solved_by_me=true`.
