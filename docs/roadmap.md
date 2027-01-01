# Release roadmap

This is a development plan, not a release schedule. GitHub milestones track the current release targets; no production rollout or target date is implied.

## Released

[v0.1.0](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.0) was published on 2026-12-19 UTC (2026-12-20 JST). Its supported installation boundary remains isolated installations only.

[v0.1.1](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.1) — correctness and recovery — was published on 2026-12-28 UTC (2026-12-28 JST). The [v0.1.1 milestone](https://github.com/git-ksk/pueue-admission/milestone/5) is closed with #40, #41 and #42 completed (3/3). The [release verification notes](releasing.md#v011-acceptance-and-publication-boundary) record the isolated acceptance boundary: independent actual payload outcomes, explicitly activated protected delivery and recovery of an explicitly owned direct helper. Arbitrary third-party detached processes remain outside that ownership boundary and must remain held when ownership is uncertain; further work is tracked in #61.

The public v0.1.1 tag and assets do not contain or claim a general migration of a pre-existing shared Mac queue. After release, #58–#60 added explicit login HOME separation, protected host routing and fixed maintenance, supporting a completed controlled transition of one existing Mac installation. This post-release local transition did not replace the v0.1.1 tag or assets and does not establish a general installation, migration or upgrade guarantee. The broader verifiable package and migration scope remains in #38.

[v0.1.2](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.2) — protected registration reliability — and [v0.1.3](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.3) — cooperative lifecycle, recovery and operational reliability — are publicly released. Their separate acceptance records document exact package and source evidence; neither public release establishes that a particular existing installation is updated.

[v0.1.4](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.4) — bounded observations and registration reliability — and [v0.1.5](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.5) — protected intake reliability — are publicly released. Their acceptance and compatibility scopes remain separate from v0.1.6.

## v0.1.6 release scope

[v0.1.6](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.6)
was published from `6b1f299`. The [milestone](https://github.com/git-ksk/pueue-admission/milestone/12)
is closed. This release requires a clean isolated installation. History
from v0.1.5 is not migrated.

### Implemented in [PR #88](https://github.com/git-ksk/pueue-admission/pull/88)

- Bound active history reads, archive eligible terminal records and safely
  prune native rows while preserving request identity (#45, #53). Reuse
  authenticated records within a single read to avoid duplicate scans.
- Check the remaining producer budget before the first durable registration
  write. With 12 seconds or less left out of 20, hold new registration.
  A later timeout can still leave partial state that requires reconciliation.
- Let authorized operators [look up a lost task ID](operator.md#recovering-a-lost-task-id)
  by request ID without resubmitting (#81). Distinguish a verified match,
  archived history, a verified miss and an inconclusive read.

### Candidate and final verification

The runtime at `7192f0e` passed the isolated [R1–R7 criteria](ACCEPTANCE_MATRIX.md#v016-release-criteria-clean-install-breaking-change).
With 128 starting rows, the slowest intake was 12.211 seconds and the
slowest dispatch was 5.648 seconds. The stricter N10 targets remain open.

After independent review fixes, [main CI](https://github.com/git-ksk/pueue-admission/actions/runs/52961217376)
passed all three jobs. The Mac and CI builds matched. R6 was waived for
v0.1.6 only. The final artifact has no 128-row latency measurement.

## v0.1.9 — Finish the v0.1.8 acceptance work

[Milestone](https://github.com/git-ksk/pueue-admission/milestone/15) ·
[Published baseline](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.8) ·
[Acceptance cases](ACCEPTANCE_MATRIX.md#v018-release-checks)

### Work and completion evidence

1. **Protect intake and recovery.** [#89](https://github.com/git-ksk/pueue-admission/issues/89) reproduces competing history
   writes and measures gate wait and hold time. [#97](https://github.com/git-ksk/pueue-admission/issues/97) must demonstrate
   progress for eligible pending and parked units under sustained pressure
   and cancellation races. [#98](https://github.com/git-ksk/pueue-admission/issues/98) covers competing controllers, lost replies,
   delayed visibility and multiple matches. Require one execution on
   confirmed success and no replay on uncertainty.
2. **Reduce repeated work.** [#94](https://github.com/git-ksk/pueue-admission/issues/94) counts HOT and lineage reads per request.
   [#95](https://github.com/git-ksk/pueue-admission/issues/95) times registration, dispatch and worker startup separately.
   [#96](https://github.com/git-ksk/pueue-admission/issues/96) separates CLI startup, package verification, native observation and
   indexed lookup. Share evidence only within a pinned read. Revalidate
   after writes and before release.
3. **Verify operation over time.** [#99](https://github.com/git-ksk/pueue-admission/issues/99) exercises real wake delivery, bursts,
   sleep, dropped notifications, timer fallback and idle cost. [#100](https://github.com/git-ksk/pueue-admission/issues/100) measures
   archive/remove pairs per hour, oldest backlog age and restored capacity
   at production thresholds through sustained BUSY and return to idle.
4. **Reconcile evidence.** [#103](https://github.com/git-ksk/pueue-admission/issues/103) retains the v0.1.8 publication record.
   Carry its unfinished checks forward. Link each result to the exact
   candidate and independently review fixes. The v0.1.8 exception expired.
   A missed or unmeasured target requires a new maintainer decision before
   publication. Keep incomplete issues open and live activation separate.

### Proposed v0.1.9 performance targets

Compare installed CLI medians on an idle isolated Mac using the same
sequential 128-row fixture as v0.1.8. Each baseline has only three samples.
These are planning targets. No v0.1.9 speedup has been measured yet.

| Operation | v0.1.8 median | v0.1.9 target | Reduction needed |
| --- | ---: | ---: | ---: |
| Keyed unit to numeric ID | 11.501 s | ≤10 s | 13% |
| Deploy to numeric ID | 10.212 s | ≤10 s | 2% |
| Dispatch after numeric intake | 4.981 s | ≤4 s | 20% |
| Durable unit to pending receipt | 3.949 s | ≤3.5 s | 11% |
| Eligible tick including registration and dispatch | 15.752 s | ≤13 s | 17% |
| Verified CLI lookup, hit / miss | 1.752 / 1.707 s | ≤1.5 s each | 14% / 12% |
| Submit to payload start probe, manual tick | 30.318 s | ≤26 s | 14% |

Numeric targets use the existing N10 median thresholds. From v0.1.7 to
v0.1.8, durable acknowledgement improved from 4.129 to 3.949 s and
combined service from 17.048 to 15.752 s. Repeating the last absolute
service improvement would yield about 14.46 s. The proposed 10–20%
reductions on the durable path require further work. Profile registration
first and budget roughly 9 s for registration and 4 s for dispatch.
Numeric dispatch is a proxy until the combined path has phase timings.
**10 s combined** is a stretch target requiring 36.5% savings.

The 26 s end-to-end target needs 4.32 s of savings. Even if receipt and
service improvements transfer in full, roughly 1.1 s must come from
elsewhere. Measure worker startup and overlap directly. Do not add phase
medians to infer start time. Report automatic wake delay separately.

Use the [sealed dataset procedure](history-performance.md). Retain all
three sequential measurements per route, including failures, holds and
missing probes. Report median, nearest-rank p95 and maximum (p95 equals
maximum for three samples). Repeat on small and 200-row queues. At 10,000
identities, hold active and native counts fixed and compare installed
intake against the same active population at small scale. Report synthetic
coverage separately. Preserve R6, the 20 s producer budget and 8 s dispatch
deadline. Never weaken verification to meet a latency target.

## v0.1.8 — Admission and dispatch performance

[Released](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.8)
from `9b16e53` in [PR #104](https://github.com/git-ksk/pueue-admission/pull/104).
The [original milestone](https://github.com/git-ksk/pueue-admission/milestone/14)
completed clean-install and rollback verification (#101) and the storage
decision and reservation checks (#102). The 128-row R6 run passed.
The maintainer accepted disclosed performance misses and measurement
gaps for this release only. Nine issues carry forward to v0.1.9.

The release serializes producer activation and shares authenticated
binding projections within a pinned observation. It keeps the encrypted
file for four outstanding claims under the existing gate. On one Mac,
25 primitive commits per size in `tools/compare_pending_store.py` gave
file/SQLite medians of 0.260/0.445 ms (4 KiB), 0.645/1.303 ms (256 KiB)
and 1.180/4.609 ms (1 MiB). Both refused a competing writer and retained
the previous value after pre-commit termination. These primitive measurements
exclude the native handoff. Revisit SQLite if the bounded file becomes
a bottleneck. The wake declaration and pressure checks still require
operational validation.

## v0.1.7 — Intake and recovery architecture

The first implementation of the [handoff design](design/intake-recovery-v017.md)
is an explicit [unit-only prototype](operator.md#durable-unit-receipts).
It preserves the default numeric contract and the existing timer. It uses
one encrypted file under the start gate to commit the payload, claim and
cancellation identities together. With only one pending slot there is no
queue ordering or database contention to optimize inside the slot. The
dispatcher revalidates authority and resource eligibility. Scheduled
retirement has a bounded batch with fresh selection per action.

At v0.1.7 release, remaining work included multiple independent slots,
a SQLite comparison, notification-driven wakeups, fairness under sustained
load, same-installation upgrades and end-to-end contention and 10,000-record
measurements. These are design targets. No default asynchronous cutover or
general deployment authorization is part of v0.1.7.

### Responsibilities to prototype

- **Intake** validates input, checks request identity, encrypts the payload
  and durably records acceptance before returning a receipt. Use
  [River's transactional enqueueing](https://riverqueue.com/docs/transactional-enqueueing),
  [unique jobs](https://riverqueue.com/docs/unique-jobs) and
  [Asynq's enqueue operations](https://github.com/hibiken/asynq/blob/master/internal/rdb/rdb.go#L78-L129)
  as references for keeping deduplication and persistence atomic.
- **Dispatcher** registers accepted work with Pueue asynchronously, checks
  resources and revalidates authorization immediately before release.
- **Reconciler** follows the [Kubernetes controller pattern](https://kubernetes.io/docs/concepts/architecture/controller/).
  Compare durable intent with observed Pueue state after interruption.
  Recover a proven match without adding another task. Hold ambiguous work.
- **Maintenance** archives eligible terminal records and prunes native rows.
  Preserve request identity and replay protection after pruning.

| Planned change | How to verify it |
| --- | --- |
| Separate durable acceptance from dispatch. Define what the caller receives while native registration is pending, how it resolves to a task ID and how existing numeric-ID clients remain compatible. | Lose the reply, restart the dispatcher and query the original request. Confirm one native registration and no duplicate execution. |
| Move expensive checks out of the intake lock where safe. Revalidate mutable evidence before publication and launch. | Measure lock hold time and history reads under concurrent submissions. Change authority or queue state between checks and confirm the operation holds. |
| Isolate interrupted registrations when ownership and independence are proven. Preserve shared safety fences whenever evidence is ambiguous. | Interrupt each durable transition. Verify independent work can progress safely and that started or uncertain payloads are never replayed. |
| Increase archive and pruning throughput with bounded batches. | Under sustained arrivals and concurrent work, measure completed archive/prune cycles per hour, backlog growth, capacity restored and lock duration. Check that ineligible rows remain untouched. |
| Evaluate SQLite as a local registration ledger with a unique request index. Keep the existing store as the comparison baseline. | Compare lookup and commit latency, contention and crash recovery. SQLite and Pueue cannot share a transaction. Interrupt the process on both sides of the native add and verify reconciliation without replay. |

### Proposed performance targets

These original design goals remain long-term objectives. The interim
column records the earlier plan. Use the v0.1.9 table above for the next
release comparison.

| Measurement | Interim goal | Design goal |
| --- | ---: | ---: |
| Keyed CLI invocation to durable acknowledgement | ≤3 s | ≤1 s |
| Dispatcher wall time for one eligible job, including pending native registration | ≤3 s | ≤2 s |
| Read-only lookup by request ID, CLI invocation to verified response | ≤500 ms | ≤100 ms |
| Keyed intake with 10,000 history records | ≤3 s | ≤1 s |

Compare small, 128, 200 and 10,000 total identities with the same active
work and fixed HOT and native populations. Grow authenticated archived
history after native removal. Count identities once across transitions.
The current native driver supports 3, 128 and 200 rows. Add a separate
verified fixture for 10,000 identities. Never raise production limits to
make a benchmark pass. Test increasing native counts and rejection at
capacity separately, including a stalled dispatcher.

Compare the synchronous baseline and prototype on equivalent workloads.
Measure CLI start, durable commit, reply, native binding, eligibility,
release and actual payload start. Existing telemetry (#48) starts too
late to measure acceptance. Correlate events privately, use a common
monotonic clock within a boot and count missing observations separately.
Report end-to-end latency including timer waits, lock wait and hold time,
and idle CPU and disk activity. Measure lookup hits, misses, pending and
archived requests separately. Repeat with concurrent producers, resource
contention and sustained arrivals. Report completed archive/remove pairs
per hour, backlog growth and recovery after load subsides.

For each route and workload report fixture type, sample count, median,
p95, maximum, failures, holds and missing samples. Keep the earlier
[N10 headroom](ACCEPTANCE_MATRIX.md) comparison separate. Do not compare
a pending acknowledgement directly with a synchronous numeric ID as a
claim of faster execution.

## Upcoming milestones

| Milestone | Issues | Exit criteria |
| --- | --- | --- |
| [v0.1.9 — Acceptance and latency](https://github.com/git-ksk/pueue-admission/milestone/15) | #89, #94–#100, #103 | Verify the nine carryovers above and record performance decisions on the release candidate. |
| [v0.2.0 — Admission and operational improvements](https://github.com/git-ksk/pueue-admission/milestone/6) | #37, #38, #39, #43, #44 | Durable pre-launch deferral across workload classes, verifiable installation and upgrades, structured outcomes, measured fairness, dispatcher health diagnostics, and broader operational acceptance. Arbitrary third-party detached helpers remain unsupported without verified lifecycle integration. |

Build on the completed #40/#42 and #41 acceptance boundaries while continuing #37/#39 and #38. Keep #61 separate from the explicitly owned direct helper already accepted in #42; never terminate an arbitrary detached process without positive ownership evidence. Keep deploy authorization and resource exclusivity intact; credential patterns must not determine execution eligibility. Each milestone requires its issue acceptance criteria, regression evidence, review and controlled rollout where applicable. Select additional native upgrade scenarios using the [risk-based release testing policy](risk-based-release-testing.md). Never automatically replay a started or ambiguous payload.

## Historical v0.1.0 plan

The following records the original release plan, not outstanding work.

This is a development plan, not a release schedule. Roadmap phases are sequential acceptance gates; implementation and isolated testing may overlap. No production rollout is implied.

| Phase | Issues | Exit criteria |
| --- | --- | --- |
| M1 - Admission correctness | #4, #5, #6 | Accepted requests survive transient blockers; deferred work does not occupy execution slots; safe identity, reservations and fairness across classes. |
| M2 - Recovery and integration | #7, #8, #9 | Isolated real-daemon tests, conservative recovery, independent review and documented migration/rollback evidence. |
| M3 - Portable configuration | #10, #11, #12 | Validated configuration, platform boundary and audited compatibility cleanup; native integration capabilities or explicit limitations. |
| M4 - v0.1.0 release | #13, #14 | Reproducible installation and removal, operator documentation, release acceptance and independent review. |

All listed issues target the [v0.1.0 release milestone](https://github.com/git-ksk/pueue-admission/milestone/4). M1–M4 are roadmap phases, not separate releases. Move an issue to another release milestone only when its target changes.

### M1 architecture prerequisites

Before architecture approval, verify native queue transitions using an isolated Pueue daemon: task identity, slot release, cancellation and restart. Do not assume Running-to-Stashed is supported. If it is not, prefer deferral before worker execution; any task replacement requires proof that the payload never launched and preservation of logical request identity.

Define durable outcomes for rejected intake, accepted deferral, uncertain registration, proven pre-launch failure, launched execution and unresolved cleanup. Exit code 75 alone never authorizes retry. Missing or ambiguous launch evidence remains fenced.

Account for queued and starting reservations across classes as well as active leases; define ownership, expiry, reconciliation, bounded bypass and sustained-arrival tests. Deployment remains non-deferred until an explicit authorization lifecycle is approved, including expiry, cancellation, payload changes and restart.

### Design constraints

- Pueue remains the authoritative task queue; admission journals are not a second scheduler.
- Validate native state transitions before committing to same-task-ID deferral. If unsupported, document the alternative and preserve logical request identity.
- Distinguish accepted deferred work from rejected intake, ambiguous registration and terminal execution failure.
- Never replay a payload after launch; uncertain ownership requires conservative reconciliation.
- Preserve deployment authorization, manual stashes and unrelated jobs.
- Fairness guarantees must be supported by evidence; no promise of starvation freedom or exactly-once external effects.

### Dependencies and priority

P0: #4 and #5 define the admission contract together; #6 builds on that contract. #7 and #8 validate and harden it, with [staged migration acceptance](migration-acceptance.md) gating migration (#9). Integration tests should begin alongside M1. P1: #10 and #11 establish the portable interface; #12 evaluates optional native features and may explicitly defer unsupported features. P2: #13 and #14 gate the initial release. Priority labels describe release work order, not vulnerability severity.

GitHub issues track acceptance evidence. Phase completion requires review of the exit criteria, not just closing issues. No target date has been committed.
