---
id: windows-rid-tracking-signed-closeout-logon-forensics
name: windows-rid-tracking-signed-closeout-logon-forensics
status: library
category: forensics
phase: analysis
tags: [windows, event-logs, 4732, 4733, 4726, 4781, 4624, rid, ed25519, openssl, pcap]
conditions_tested:
  - "Security-channel XML exports from two Windows hosts, gzip-JSON dispatch and snapshot objects in a pcap, Ed25519 detached signature over a CSV closeout; Python 3 with scapy, OpenSSL 3."
limitations:
  - "Event field names (MemberSid, TargetSid, TargetUserSid, LogonType) are those of the exports seen; raw EVTX needs conversion and field names should be re-checked."
  - "Assumes the log export is complete for the window of interest; cleared or filtered logs invalidate absence-based conclusions."
  - "Dispatch/closeout schemas are case-specific; the method (accepted revision, verified signature, SID identity) is what transfers."
targets_validated_on: 1
last_verified: 2026-12-03
mitre_attack: [T1078, T1098, T1021.001]
---

## Trigger

A forensics question asks for an exact composite answer (host, account RID,
EventRecordID) about which account kept privileged group membership and its
first remote logon, with a decoy: multiple dispatch revisions or hosts, a
reused account name, and a signed authority file. Clues in the brief: "use
the accepted dispatch", "account deletion terminates that identity",
"EventRecordID is scoped to its computer", a detached signature.

### Fast applicability check

```bash
grep -cE '<EventID>(4732|4733|4726|4781|4624)</EventID>' "$SECURITY_XML"
```

**Positive signal:** group-membership, deletion, rename and logon events all present for the host.
**Negative signal:** no 4781/4726 events; then name-based tracking may suffice and the RID trap does not apply.

## Prerequisites

| Requirement | Detail |
|---|---|
| Access level | Evidence files only |
| Network position | none |
| Tools required | python3 (scapy for pcap), openssl >= 3.0 |
| Credentials | none |

## Procedure

### Step 1: Pick the authoritative dispatch revision

Extract gzip-JSON bodies from the pcap (reassemble each TCP stream, split at
the header terminator, `gzip.decompress`). Among entries for the receipt/case
id, take the revision whose state is `accepted`; ignore `superseded` ones even
if they appear first. Follow its snapshot id to the host, change id and
account inventory (SID -> name). The superseded revision usually points at a
different host and yields a mirrored wrong answer.

### Step 2: Verify the signed closeout before trusting it

```bash
openssl pkeyutl -verify -pubin -inkey "$PUBKEY_PEM" -rawin -in "$CLOSEOUT_CSV" -sigfile "$CLOSEOUT_SIG"
```

**Expected output pattern:**
```
Signature Verified Successfully
```

Then read the row for the change id: which SID was removed and which was
approved for retention.

### Step 3: Track identity by SID/RID, not by name

Replay the host's events in order, keyed on the SID:

- 4732 adds `MemberSid` to the group; 4733 removes it.
- 4726 deletes the account (`TargetSid`): the identity ends; drop it even if a later account takes the same name.
- 4781 renames an account: the SID is unchanged, only the label moves. A name may therefore belong to two different SIDs over time.

```python
members = {}
for ev in events:                      # chronological
    if ev.id == "4732": members[ev.MemberSid] = True
    elif ev.id == "4733": members[ev.MemberSid] = False
    elif ev.id == "4726": members.pop(ev.TargetSid, None)
survivors = [s for s, m in members.items() if m and s in inventory and s not in (removed, approved)]
```

Restrict to inventoried accounts; later additions not in the inventory are out of scope.
RID is the last dash-separated component of the SID.

### Step 4: Find the first remote-interactive logon for that SID

```python
logon = next(e for e in events if e.id == "4624"
             and e.TargetUserSid == sid and e.LogonType == "10"
             and e.time.startswith("$REPORTED_MINUTE"))
```

LogonType 10 only (RemoteInteractive); LogonType 3 events in the same minute
are network logons, not the answer. Take `EventRecordID` from the host that
the accepted dispatch named; record IDs are per-computer.

### Step 5: Assemble the answer in the required format

Combine the lowercase host, decimal RID and EventRecordID exactly as the brief specifies.

## Expected success signal

Exactly one surviving inventoried SID after replay, and a single earliest
LogonType 10 logon for it in the reported minute.

## Verification

Re-run the chain on the superseded revision's host to confirm it produces a
different (decoy) answer, and confirm the surviving SID's name history via
the 4781 event. Save the run output under `evidence/`.

## Alternative approaches

- Use `evtx_dump`/`python-evtx` plus jq on raw EVTX, with the same SID-keyed replay.
- Cross-check membership with 4728/4756 if the group is domain-scoped.

## Known false positives

- Name-based matching conflates a deleted account and a renamed one that reuses its name.
- An earlier LogonType 3 event for the same SID in the same minute.
- Record IDs from a different host with the same layout.

## Failures

- Trusting the first dispatch entry, or the newest by file order rather than its `accepted` state, picks the wrong host.
- Not verifying the signature leaves the closeout's authority unproven.

## Stop conditions

- Signature verification fails: treat the closeout as untrusted and report that instead of using it.
- Zero or multiple surviving SIDs after replay: the log window is incomplete or the inventory filter is wrong; do not guess.
