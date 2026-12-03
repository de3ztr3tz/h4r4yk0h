---
id: rtp-return-leg-delay-residual-position-stego
name: rtp-return-leg-delay-residual-position-stego
status: library
category: forensics
phase: analysis
tags: [voip, sip, rtp, l16, steganography, pcap, dtmf, crc32, position-coding]
conditions_tested:
  - "Offline pcap of SIP/UDP calls with RTP dynamic payload L16/8000 mono plus telephone-event; packets reordered and duplicated; one call carried a return RTP leg that was the outbound audio delayed by a fixed integer sample lag with sparse +/-1 differences."
limitations:
  - "Only one capture validated. The chunk size (8), symbol width (3 bits), burst length (24 chunks), calibration spacing and CRC-32 trailer layout are properties of that capture; re-derive them from the calibration hint and residual statistics."
  - "Assumes a lossless 16-bit linear codec with no hole in the timestamp grid after dedupe. Lossy codecs (G.711, Opus) or packet loss would destroy +/-1 sample differences; not tested."
  - "Marks were only ever +/-1 and their sign carried no data there; a sign- or amplitude-coded channel is untested."
  - "Frame header (2-byte length) and CRC-32 over the message body were observed; other framings need the same verify-then-adjust step."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: [T1027.003]
---

## Trigger

A pcap holds SIP calls with RTP carrying raw linear PCM (`rtpmap ... L16/8000`)
alongside `telephone-event`, and one call has a second RTP direction. Signs:
packets are out of order or duplicated, a SIP `INFO` (or similar) body mentions
a "self-test", "calibration" or "slot walk" at a tick offset, and DTMF events
occur between audio bursts.

### Fast applicability check

Rebuild both legs on the RTP-timestamp grid, then count non-zero samples of
`ret[n+lag] - out[n]` for lags 0..200. A sharp minimum at one lag with a few
hundred non-zero samples, all `+/-1`, is the channel.

```bash
# run Steps 1-3 below, then inspect the printed lag, count and value set
```

**Positive signal:** one lag gives a residual that is almost entirely zero with
values restricted to `{-1,+1}`.
**Negative signal:** residual is dense or has no clear minimum (different
signal, lossy codec, or the legs are independent audio).

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Local pcap |
| Network position | None |
| Tools required | Python 3, numpy, scapy (or tshark) for the RTP dump |
| Credentials | None |

## Procedure

### Step 1: Dump RTP to JSON lines and read the SIP text

```python
# rtp_dump.py: header fields + payload per UDP packet that is not SIP
import sys, json, struct
from scapy.all import rdpcap, UDP, IP
out = open(sys.argv[2], 'w')
for p in rdpcap(sys.argv[1]):
    if UDP not in p or 5060 in (p[UDP].sport, p[UDP].dport): continue
    b = bytes(p[UDP].payload)
    v, mpt, seq, ts, ssrc = struct.unpack('>BBHII', b[:12])
    out.write(json.dumps({'src': f'{p[IP].src}:{p[UDP].sport}', 'pt': mpt & 127,
        'seq': seq, 'ts': ts, 'pl': b[12:].hex()}) + '\n')
```

```bash
python3 rtp_dump.py $PCAP $WORK/rtp.jsonl
tshark -r $PCAP -Y sip -T fields -e sip.Method -e sip.msg_body | grep -v '^\s*$'   # INFO hints
```

### Step 2: Rebuild each leg by timestamp, dedupe by sequence number

Place every unique-seq packet at offset `ts - ts_min`; never trust arrival
order. Check `holes == 0`.

```python
import json, numpy as np
R = [json.loads(l) for l in open(RTP_JSONL)]
def leg(src):
    seen = {}
    for r in R:
        if r['src'] == src and r['pt'] == PT_AUDIO: seen.setdefault(r['seq'], r)
    t0 = min(r['ts'] for r in seen.values())
    n = max(r['ts'] - t0 for r in seen.values()) + SAMPLES_PER_PKT
    a = np.zeros(n, np.int64)
    for r in seen.values():
        s = np.frombuffer(bytes.fromhex(r['pl']), '>i2')   # L16 is big-endian
        a[r['ts']-t0 : r['ts']-t0+len(s)] = s
    return a
out, ret = leg(OUT_SRC), leg(RET_SRC)
```

### Step 3: Find the delay and the residual

```python
lag = min(range(0, 400), key=lambda L: np.count_nonzero(ret[L:] - out[:len(ret)-L]))
res = ret[lag:] - out[:len(ret)-lag]
pos = np.nonzero(res)[0] + lag          # positions on the return timeline
print(lag, len(pos), sorted(set(res[res != 0].tolist())))
```

### Step 4: Calibrate chunking from the hint

If the hint says "slot-walk 0..N-1 at return tick T", the marks starting at `T`
are spaced `chunk+1` apart, i.e. mark `k` sits at offset `k` inside successive
chunks. That gives the chunk size and proves `symbol = (pos - base) % chunk`.

```python
print([int(p) for p in pos if T <= p < T + 100][:12])   # expect spacing chunk+1
```

### Step 5: Split the residual into bursts and read symbols

Group marks into bursts by gaps (marks after the calibration region). Burst
base is the packet-aligned start (`(first // PKT) * PKT`); the n-th mark must
fall in chunk n (assert it). Symbol = offset within chunk; join
`ceil(log2(chunk))`-bit symbols to bytes.

```python
bits = ''.join(format((p - base) % CHUNK, f'0{SYMBITS}b') for p in burst)
data = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits) // 8 * 8, 8))
```

### Step 6: Order bursts by DTMF and verify

Telephone-event payload byte 0 is the digit (dedupe by event timestamp). Digit
sequence aligned with bursts in time order gives each burst's rank; sort by
digit and concatenate. Parse `u16 length | body | CRC-32(body)` and compare.

```python
import zlib
L = int.from_bytes(blob[:2], 'big'); body = blob[2:2+L]
assert int.from_bytes(blob[2+L:6+L], 'big') == zlib.crc32(body)
```

## Expected success signal

Residual has one lag with only `+/-1` values; calibration marks reproduce the
hinted spacing; each burst has exactly one mark per chunk; the reassembled
blob's trailer CRC-32 equals the recomputed CRC.

## Verification

```bash
python3 -I solve.py $RTP_JSONL $OUT_SRC $RET_SRC | tail -3   # Steps 2-6 assembled in one script
```

**Confirmed when:** the printed `computed` CRC-32 equals the `trailer` CRC-32
and the body is printable text/the expected structure.

## Alternative approaches

| Tool | Command | Notes |
|---|---|---|
| Wireshark RTP player / Audacity | export both legs to wav, subtract with a sample shift | Manual; loses exact timestamp placement when packets are reordered |
| sox | `sox -m -v 1 a.wav -v -1 b.wav diff.wav` after `pad` of the lag | Fine for visual check, not for sample-exact marks |

## Known false positives

- A residual minimum at lag 0 or at a packet-size multiple can be genuine
  echo/duplication in the capture, not the channel; require `+/-1` sparsity.
- Duplicate packets summed instead of de-duplicated create doubled samples that
  look like marks; dedupe by `seq` first.
- Decoys: other calls in the same pcap may have no return leg or no marks.

## Failures

| Symptom | Cause | Workaround |
|---|---|---|
| Chunk-index assertion fails | Residual indexed on the outbound instead of the return timeline (shifted by `lag`) | Add `lag` to positions before taking offsets |
| CRC mismatch but text looks right | Wrong burst order, or CRC computed over the length-prefixed bytes | Recheck DTMF digit-to-burst alignment; try CRC over body only |
| Many holes after rebuild | Packet loss or wrong payload type filter | Verify `PT_AUDIO` from the SDP `rtpmap` |

## Stop conditions

- No lag yields a sparse residual (legs are independent or lossy-coded).
- Marks exist but chunk/symbol decoding fails after the calibration hint was
  used literally and tried with both `chunk` and `chunk+1`.

## References

- RFC 3550 (RTP), RFC 4733 (telephone-event), RFC 3551 (L16)
- Related: [[saleae-logic-can-log-replay]]

## Evidence

Evidence is recorded in the learning review: a rebuilt-stream rerun printing
lag, residual value set, burst positions, DTMF order and a matching CRC-32.
