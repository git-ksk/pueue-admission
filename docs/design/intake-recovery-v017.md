# v0.1.7 intake and recovery design

**Design and longer-term goals.** See [the implemented v0.1.7 subset](../operator.md#durable-unit-receipts) for the current contract. The numeric CLI stays in effect. The first milestone is a crash-safe handoff for one keyed request. Pueue owns scheduling and execution. The local ledger owns accepted requests until native registration can be proven. It cannot grant execution.

## Prototype storage decision

A fresh activation initializes one required private file bound to the
activation bytes and current file-custody key. It contains an encrypted
claim or empty slot and up to 128 retired cancellation aliases. Payloads
use the existing 256 KiB limit including encoding overhead. The complete
slot is bounded at 272 KiB. A producer holds the start gate. A dispatcher
also takes the controller first. Each state change publishes a synced
private file by rename, then syncs the directory and verifies the result.
No native call is made by the acceptance path to add or release a task.

The controller runs at most one pending registration under the normal
20-second producer budget. It releases the start gate before an independent
eight-second dispatch pass. Neither pass can borrow time from the other.
Registration syncs a preparation journal, validates again and requires
at least three seconds remaining before granting ATTEMPTED
immediately before the first reservation. The grant authorizes a single
writer only. Once granted, even an apparent pre-add interruption can require
manual investigation. The old receipt and release checks stay authoritative.

## 1. Caller contract

Start with an explicit opt-in for protected, keyed, parked submissions. Require a capable installation and an enabled consumer. Reject unsupported modes before writing. Never silently fall back. Unkeyed submissions, deploy (including approval lifetime), legacy routes, sidecars and special review modes keep their current paths. They still obey shared capacity and safety fences.

Keep numeric stdout and exit 0 for a verified native ID on the existing submit path. Never print a token, placeholder ID or JSON to a numeric client. For the opt-in path, propose one versioned JSON object on stdout, for example `{"schema":1,"state":"PENDING"}`. The caller already holds the stable request ID. Scope it to the selected installation and deployment. An acknowledgement proves durable acceptance only. No raw request ID, token, command, environment, path or credential belongs in the response or telemetry.

| Verified evidence for the original key | Opt-in observation | Existing interface |
| --- | --- | --- |
| Durable and eligible for first registration, no attempt yet | PENDING, exit 0, no task ID | Pending submit or lookup holds with 75 |
| Proven native binding and committed registry | MATCH with actual task ID and existing receipt semantics | Same numeric submit ID and existing MATCH shape |
| Archived or pruned with authenticated identity | ARCHIVED, no live ID | Existing archived result, submit holds |
| Proven cancellation before any add attempt | CANCELLED, no task ID, no replay | HOLD, exit 75 |
| Verified absence across all stores in one stable snapshot | NOT_FOUND on lookup only | Existing verified miss |
| Attempt unresolved, conflicting evidence, unavailable authority or expired observation | HOLD, exit 75 | HOLD, exit 75 |

For opt-in submit, only PENDING and MATCH are successful outcomes. Return 75 on a conflicting contract, cancellation, archival or uncertainty. Never report a new acknowledgement before commit. A failed wake after commit does not invalidate acceptance.

Keep standalone and selected-host observers read-only. Preserve their different receipt fields. A lost response calls for lookup in the original deployment. No result, timeout or exit 75 authorizes resubmission, replacement IDs or payload replay. A native Done alone establishes neither payload success nor cleanup.

## 2. Ownership and durable acceptance

1. Validate the route, request, payload, group, estimates, configuration and authorization. Capture the original execution context. Reuse the current authenticated alias and full request contract. The response format is outside the contract. A changed command, cwd, payload HOME, resource request or approval cannot claim the old receipt.
2. Under the shared admission gate, resolve existing ownership **before** checking new capacity. Serialize both submit paths, registration, cancellation and retirement against the same identity. Resolve pending records, legacy identities, HOT records, cold history and removal proofs. Missing or inconsistent evidence holds. Recheck mutable authority after work done outside the gate. Never allow an older writer that ignores pending ownership.
3. Reserve one logical slot per request. Count unbound reservations plus occupied capacity without counting a bound request twice. Check parked slots (currently 32), projected registry/index bytes, HOT and native limits, pending ciphertext count and bytes, disk headroom and space to finish binding. Account for direct writers sharing these limits. Hold new work on exhaustion. Preserve existing receipts and reservations through restart and pressure. Consuming a reservation must not require a second free slot. This reserves storage, never CPU, RAM or execution permission.
4. Commit the unique claim, authenticated encrypted payload, capacity debit, durable order and ACCEPTED state together before replying. A reservation in [resource_payload.py](../../resource_payload.py) alone cannot restore a command. The existing sealed payload authenticates a binding obtained **after** native add. Use a distinct versioned pre-registration envelope authenticated against deployment, generation, alias, token, contract and approval context. Preserve the existing key and private-file protections. No plaintext spill to journals, temporary files or backups.
5. Compare a crash-safe file implementation with a local SQLite transaction and unique index. Choose one authoritative writer before rollout. For SQLite include journal/WAL, side files, full-disk and busy handling in durability, privacy and recovery tests. A unique constraint alone cannot validate existing history or commit Pueue changes. Define lock order using the existing host/controller/start gates before adding storage locks. Never keep a database transaction open over native calls.

## 3. Registration state machine

Use a bounded pending ledger separate from the current single pending HOT token. Keep a single writer for native registration and shared journal updates. Run reconciliation before new mutations. Process the oldest eligible acceptance with a bounded work budget. Do not starve already registered jobs. The reconciler can run inside the existing tick.

Before stage B, specify the on-disk schema, byte ceilings, commit and sync points, gate order and recovery proof for every partial write. Before stage C, define a monotonic tick deadline with a reserve for dispatch and cleanup. Refuse a new attempt if the remaining budget cannot cover publication. Never extend a timeout to make a target pass.

| Durable state | Allowed next action after revalidating authority | Crash or uncertainty |
| --- | --- | --- |
| No committed acceptance | Permit a first claim only after a verified miss | Incomplete publication holds until resolved |
| ACCEPTED | One owner atomically changes it to ADD_ATTEMPTED and durably records the attempt before calling native add in Stashed mode | A successor may claim only a proven unattempted ACCEPTED record |
| ADD_ATTEMPTED | Only the owner that just committed this transition may issue the single add. Validate the returned native identity and seal the native-bound payload | Never add again, even after owner death before the call, timeout, zero visible rows or a delayed response |
| BOUND | Prove the binding and finish the registry, index and history updates idempotently | Reconcile only a unique authenticated match. Missing binding, multiple candidates or mutation holds |
| REGISTERED | Return MATCH. Transfer the reservation, retire redundant staging data only after durable proof, then use normal dispatch checks | Recover incomplete cleanup without another add or launch |
| Terminal and archived | Retain authenticated identity across native removal | A missing native row cannot free the key |

Keep the staging envelope recoverable until the native-bound ciphertext and registration are verified. Never expose both as executable. During handoff require matching deployment, token, contract, native ID, creation identity, expected command, path, group, dependencies, fingerprint, Stashed state and absence of release or launch evidence. A matching label alone proves nothing. In particular, add success before durable binding stays held under the [current recovery proof](../../resource_registration_recovery.py). Do not infer failure from elapsed time.

Before release, revalidate the selected generation, configuration, approval, native row, lease and resource exclusion. Retain the independent enqueue fence and worker checks. A revoked or expired request cannot launch. A pending cancellation may close only a proven unattempted claim under the same lock, retaining a no-start identity proof. Once attempted, use existing proven revoke rules or hold. Never erase an ambiguous claim to regain capacity.

**Hold scope.** Start with existing global fences. A local hold may be bypassed only after proving the affected key, token, capacity and ownership are isolated and all shared evidence is sound. A shared journal, inconsistent history root, unknown native row, uncertain lease, missing key or changed authority blocks affected shared mutations. Expose a sanitized reason, age and next read-only check. Preserve evidence for manual reconciliation. No automatic reset, owner takeover after attempt or new-ID workaround.

## 4. Progress, maintenance and rollout

- Measure time to first registration separately from the dispatch tick. The current 30-second timer can dominate a two-second tick. Prototype a coalesced wake after commit with periodic catch-up for lost signals. Verify duplicate wakes, restart, burst fairness, bounded polling and idle resource cost. A wake carries no execution authority.
- Bound maintenance by both operation count and elapsed time. Recheck eligibility, dependencies, helper evidence, authority and shared fences before each operation. Persist progress per operation. Resume a partial archive or removal before selecting another row. Preserve the current BUSY rule for Running, Queued or Paused work until independent safe selection is proven. Batching alone cannot restore capacity under continuous BUSY. Report oldest pending age, pressure, last progress, consecutive deferrals and recovery after quiescence.
- Roll out readers, writer exclusion and consumer support before enabling the producer. Disable new acceptance first on rollback. Drain and verify pending, attempted, bound and cleanup records before changing generation, downgrading, switching installations or uninstalling. An empty native queue is insufficient. Refuse incompatible formats and preserve old keys and evidence. No v0.1.6 in-place upgrade promise. Require an isolated cutover and rollback rehearsal before any live change.

## 5. Implementation order and acceptance

Each stage needs isolated evidence before its dependent stage. Keep the opt-in disabled on existing installations.

| Stage | Required evidence |
| --- | --- |
| A. Baseline and protocol fixtures | Pin numeric callers, both observers and all result shapes. Record the existing time to native ID and actual payload start. Reject unsupported clients and routes without mutation. |
| B. Durable store, no native add | Race old and new paths with equal and changed contracts. Lose the acknowledgement. Restart with 31 occupied parked slots and two new concurrent claims. Admit at most one. Test byte limits, full disk, swapped ciphertext, wrong key, stale generation, duplicate lookup at capacity and archived keys. |
| C. Registration and recovery | Kill the writer on both sides of every durable transition and native call. Include two dispatchers, delayed replies, zero/one/multiple matches, binding loss, cancellation and approval changes. Count adds and payload starts independently. Require at most one of each, zero starts while held and no lost acknowledged request. Demonstrate unrelated progress only where isolation is proven. |
| D. Maintenance and cutover | Inject a fault between every archive/remove operation. Exercise continuous arrivals, sustained BUSY, return to idle, blocked helpers and permission changes. Verify capacity recovery, retained IDs and rollback refusal with an empty queue plus one pending claim. |
| E. Release decision | Run isolated real-daemon, restart, package and regression checks, independent review and the [performance comparison](../roadmap.md#proposed-performance-targets). Record revision, artifact digest, platform, counts, failures, holds and exclusions. Publish sanitized aggregates only. Decide on storage, wake strategy and release limits from results. |

The v0.1.6 R6 exception does not carry forward. A synthetic benchmark cannot establish real-daemon recovery or live operational acceptance.
