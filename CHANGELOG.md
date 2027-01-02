# Changelog

Notable user-facing changes will be recorded here. The project follows [Semantic Versioning](https://semver.org/) for published releases; the 0.x series is initial development.

## [0.1.9] — Unreleased

- Recover an interrupted dispatch before registering another job. Inspect aggregate recovery state without replay and distinguish fairness holds from resource waits.
- Bound the two producer gate acquisitions by one deadline. Recheck the intake file and native queue before returning a lookup.
- Separate maintenance activity, last successful action, reserved capacity and oldest eligible age.
- Keep the clean-install boundary. No automatic activation, transfer of requests or migration of history.

## [0.1.8] — Bounded durable intake

- Use a clean private installation. Drain outstanding receipts on the previous instance before cutover. No import or in-place upgrade.
- Queue up to four opt-in durable units and observe aggregate counts. A missing working directory can be skipped before an attempt. An uncertain native add still blocks replay.
- Serialize producer activation, reuse verified bindings within one observation and protect pending capacity during policy changes.
- Generate an optional dispatcher LaunchAgent declaration. Activation remains an owner operation.
- Extend a verified private benchmark dataset without rebuilding its starting history.

## [0.1.7] — Durable unit receipts

- **Clean install required.** Drain and preserve the prior private instance offline. No cross-installation deduplication.
- Opt into encrypted deferred registration with `unit --request-id KEY --ack durable-v1`. Existing numeric callers and deploy authorization retain their contracts.
- Observe pending work by key, cancel a proven unattempted claim and reconcile interrupted publication without a second native add. One outstanding slot per installation. Uncertain attempts remain held.
- Scheduled history maintenance rechecks eligibility between up to four operations within one start budget. Manual ticks retain the one-operation limit.
- Add isolated restart, fault and keyed timing fixtures. See the [verification scope](docs/releasing.md#v017-verification).

## [0.1.6] — Bounded authenticated history

- **Breaking:** v0.1.6 requires a clean install. History and state from v0.1.5 or earlier are not carried over; drain the queue and move old state aside first.
- #45: Authenticated alias/token index, retained terminal history proofs and bounded hot payload/registry reads for history created by v0.1.6.
- #53: Skip terminal rows before pending-group token parsing; preserve existing active-group validation and scheduler semantics.
- Reuse a single verified HOT history view per Stashed observation and within an exact keyed-ID lookup; keep independent release and enqueue fences.
- Reuse verified registration records during a history scan and check for changes before returning the result.
- #81: [Look up a lost task ID](docs/operator.md#recovering-a-lost-task-id) with `observe protected request <request-id>` without resubmitting work. An inconclusive read remains on hold.
- Hold new protected history registrations before the first durable write when 12 seconds or less remain in the producer budget. The `precommit-budget` diagnostic identifies this condition. Later interruptions can still require reconciliation.
- Scope each independent dispatch target recheck to a pure authenticated history view; preserve full native/registry/key/metadata verification and the existing release fences.
- Add fresh authenticated history initialization and automatic terminal archive/prune for eligible records, with preserved replay protection.
- Archive verified owned helper records with their job. Defer incomplete helper records without blocking later eligible jobs. Report selection timeouts and stale maintenance status.
- Restrict archived request lookup to proven keyed registrations. Document the standalone observer separately from the selected host route.
- Reuse macOS ACL function signatures while querying every descriptor and checking the fresh result as before.
- Protected intake uses a 20-second internal budget; dispatcher remains at 8 seconds. Report the 15-second outer CLI intake performance target separately from the 20-second internal hard budget. Native R6 intake observation is capped at 30 seconds with no uncertain replay.
- Isolated clean-install, prior-state refusal, rollback, retirement and 128-row performance evidence is recorded in [release verification](docs/releasing.md#v016-clean-install-release-evidence). The 15-second outer intake target passed; the stricter operational margin target did not.

## [0.1.5] — Candidate: bounded protected intake reliability

- #86: Reuse one authenticated read scope for each pure keyed intake observation, including the exact post-bind projected row's fingerprint and request contract. Retain fresh independent pre-bind and committed-record confirmation, the original fifteen-second intake deadline, and the existing journal, native ID, registry and encrypted custody checks. Legitimate peer completion does not invalidate an unchanged target and immutable inventory.
- No new cancellation, replay, admission, or recovery authority. Compatible update from the exact v0.1.4 package and independent native large-history acceptance are required before release.

## [0.1.4] — Candidate: bounded observations and registration reliability

- #75: Reserve capacity for parked and unresolved dispatching records. Only exact authenticated historical overflow of 33 never-released native stashes may recover and drain; no new intake while the reservation is full, no broad capacity increase.
- #76: Read global protected status in one bounded shared-gate capture; do not repeatedly authenticate history per row or use raw fallback on incomplete proof.
- #77: Collect telemetry from one verified queue observation, retain the previous committed sample on observation or database failure, and publish each complete sanitized sample atomically. Report age/staleness without presenting missing measurements as zero.
- #78: Report independently validated creation-to-enqueue, creation-to-wrapper-start and enqueue-to-wrapper-start means and sample counts. Unknown or inconsistent timestamps do not enter the denominator.
- #79: Document a strict one-shot wait receipt check; wrapper success alone, incomplete receipt, timeout or cleanup fence is not a successful payload result.
- #80: Show last verified parked defer reason and observation age where available. Advisory diagnostics never grant admission or change the scheduling outcome.
- #82: Add an explicit protected batch status observation for 1–10 distinct native IDs using one verification scope. Preserve the single-task result contract and refuse malformed/unknown/unauthenticated batch evidence.
- #84: Retire a fully committed, independently authenticated, still-unreleased registration journal through a durable private preparation marker and fresh retirement tick. Neither tick enqueues or rewrites registration history; incomplete or ambiguous cases remain owner review. Bound final confirmation within existing intake budgets and expose only fixed pending-registration observations.
- Exact v0.1.3 → v0.1.4 compatible package verification and independent native/CI acceptance are required before publication or controlled live update. Earlier exact inventory readers remain available, but do not authorize direct older-source upgrade.

## [0.1.3] — Release notes: cooperative lifecycle, recovery and operational reliability

- #61: Explicit opt-in cooperative detached worker lifecycle with authenticated readiness and durable EOF/terminal evidence. A scope violation or unverified detached process remains HOLD; arbitrary vendor-owned workers are not adopted or signalled.
- #67: Reuse existing protected read-only snapshot verification separately for each of the two locked recovery observations. Drop the view before process inspection and archive, retain unchanged lease bytes/inode and PID-birth checks, and keep the existing dispatcher time budget.
- #68: Use a short shared start-gate lock and one verified snapshot for explicit protected task reads. Bound routed status/log/wait observations and report fixed privacy-safe reasons on failure; validate matching, semantically consistent receipts. No admission or replay authority.
- #69: Reserve a bounded 4 MiB identity index entry before new protected registration, preserve exact same-ID acknowledgements, and reconcile already-accepted identities against a finite registry-derived bound without truncating history.
- #70: Publish lease and registry state via unique owner-only temporary files, checked inode/directory identity and durable replacement. Uncertain writes HOLD, preserving evidence rather than restoring stale records or replaying work.
- #71: Give cooperative helper startup independent bounded transfer, preflight, readiness and durable-proof phases with a shared 20-second monotonic cap. Intermediate markers do not authorize the main payload. The direct-helper protocol is unchanged.
- #73: Within the unchanged eight-second dispatch tick, use separate fresh authenticated selection reads and one-use target proof, without repeated per-row history scans or a post-phase full projection. Insufficient time before phase publication defers without writing an intent. Only an exact, independently corroborated never-released protected stash may restore its original parked phase; recovery does not enqueue, add, or replay, and a later normal tick must re-evaluate admission. A release witness or uncertainty remains HOLD.
- Inactive package publication uses a durable pending marker and briefly makes only the exact new staging root writable for same-parent rename, then re-seals and verifies it before activation. This fixes the reproduced Darwin permission error without making existing generations or staged descendants writable. Uncertainty preserves the previous active authority and blocks another package operation. Both ordinary and protected-compatible package paths use this helper.
- Exact published v0.1.2 → v0.1.3 compatible package acceptance passed on the reviewed source tree, retaining the validated historical v0.1.1 inventory reader. Publication and controlled live update remain separate gates. See [verification and publication boundary](docs/releasing.md#v013-acceptance-and-publication-boundary) and [GitHub Releases](https://github.com/git-ksk/pueue-admission/releases) for exact published tags, assets and checksums.

## [0.1.2] — Release notes (2026-12-29 UTC): protected registration reliability

- Explicit same-ID registration reconciliation for an already authenticated never-released native stash (#63).
- Bound gate-scoped protected snapshot history scans and report privacy-safe intake phases; no enlarged admission budget (#64).
- Exact-version compatible protected update, preserving custody, existing task identities and old installed files, with CLOSED recovery and final activation gates (#65). Public version and exact artifact are recorded in [v0.1.2](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.2); a live update requires separate acceptance.

## [0.1.1] — Release notes (2026-12-28 UTC)

- #40: Preserve the actual payload launch and exit independently of the native wrapper and cleanup results. Missing or ambiguous outcomes remain HOLD; never replay a started attempt.
- #41: New explicitly activated protected v2 installations seal supported effective arguments and environment bytes with existing Python AES-GCM, using an owner-only file key provider. Native queue identities are opaque and diagnostics are bounded and encrypted. Credential-shaped arguments are no longer an admission blocker on the protected route; missing, insecure or changed keys HOLD. No plaintext fallback, historical plaintext rewrite, Keychain helper or Apple Developer account.
- #42: Explicitly opt into a directly owned helper alongside the main payload. A separately supervised guardian terminates and reaps only its direct child after supervisor loss, preserves the main payload outcome, and allows lease retirement only after the exact native attempt, terminal proof and two matching locked absence observations. Arbitrary detached or unverified descendants remain HOLD; no sampled PID/PGID signals or automatic adoption. Dispatch inspection retains its bounded custody view and fresh authority verification.
- Limited #38 prerequisite: deterministic verified macOS arm64 CPython 3.14 dependency package for the isolated protected install. Explicit owner setup and activation only; no automatic shared-queue migration, key recreation, permission repair, rotation, protected-state downgrade or destructive history rewrite. Historical flat installation compatibility remains separately fenced.
- Isolated acceptance: 409 regression/custody tests, seven native Pueue checks, native package lifecycle, protected delivery/output checks and an actual native owned-helper supervisor-loss/recovery scenario passed. See the [verification and publication boundary](docs/releasing.md#v011-acceptance-and-publication-boundary). Publication status and exact released artifact checksums are recorded in [GitHub Releases](https://github.com/git-ksk/pueue-admission/releases); this changelog is not publication or shared deployment evidence.

## [0.1.0]

- Initial research implementation of Pueue resource admission and cooperative supervision.
- Opt-in stashed intake across six non-deploy classes with stable request IDs, bounded backfill and verified orphan reconciliation.
- Validated settings, reference-only Cloud Run bindings and consolidated native status handling.
- Offline private installation, version switching, rollback and command removal. See the [operator guide](docs/operator.md).
- Requires macOS arm64, Python 3.14 and Pueue 4.0.5. No shared-daemon rollout or automatic migration. Legacy unkeyed work can occupy slots while waiting.
- Regression CI, security reporting policy and release roadmap.

v0.1.0 was published for isolated installations. See the roadmap for subsequent releases and the remaining deployment gates.
