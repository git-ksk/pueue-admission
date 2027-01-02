# Release process

Use one GitHub milestone per target version. Keep roadmap phases separate. Assign issues only when their release target is agreed; move deferred issues explicitly and document the reason.

Before publishing:
- Review every roadmap exit criterion and milestone issue; closing issues alone is insufficient.
- Require passing regression CI, isolated real-daemon integration and fault/restart tests, version-appropriate migration or prior-state refusal and rollback evidence, and independent review.
- Verify supported platform versions, installer/uninstaller, security boundaries and operator documentation.
- Update CHANGELOG.md and README.md through a reviewed PR. Verify main CI on the exact release commit.
- Obtain maintainer approval before creating an immutable v-prefixed SemVer tag and GitHub Release. Publish release notes and verified artifacts with checksums when applicable.
- Close the milestone only after publication and verification. Never silently replace a published tag or artifact.

This is a planned process; no release or production deployment is authorized by this document.

## v0.1.9 verification

Use [milestone 15](https://github.com/git-ksk/pueue-admission/milestone/15) and
[the release checklist](https://github.com/git-ksk/pueue-admission/issues/103).
Repeat the [acceptance matrix](ACCEPTANCE_MATRIX.md#v018-release-checks)
with the published v0.1.8 ZIP and tagged source as the predecessor. Apply the
additional R01–R12 checks in the issues, including zero to one possible
executions after uncertain enqueue and zero before any possible release.
Use the [private dataset procedure](history-performance.md) for the current
candidate. The previous performance exception expired with v0.1.8.

## v0.1.8 verification

Before publication reconcile the [v0.1.8 milestone](https://github.com/git-ksk/pueue-admission/milestone/14),
[acceptance matrix](ACCEPTANCE_MATRIX.md#v018-release-checks) and
[decision checklist](https://github.com/git-ksk/pueue-admission/issues/103).
Link every implementation PR to its issues and milestone. Resolve missing
coverage, record independent review of the final changes and verify full
main CI on the publication commit. Record explicit maintainer decisions
for missed or unmeasured targets before seeking publication approval.
Keep the checklist open through tag and asset readback. Live installation
requires a separate decision.

For v0.1.8 the maintainer authorized publication with disclosed performance
misses and unmeasured cases if safety checks and the mandatory installed
128-row R6 comparison pass. Keep timeouts unchanged. Record the actual
measurements, limitations and outstanding work. This exception expires
after this release.

## v0.1.7 verification

Target a new private installation on macOS arm64, CPython 3.14 and Pueue
4.0.5. Use [the v0.1.7 release matrix](ACCEPTANCE_MATRIX.md#v017-release-checks).
Verify the exact v0.1.6 ZIP and source before refusal and rollback tests.
Run the installed performance driver with `--exercise-intake` on a fresh
private endpoint for the restart and interrupted handoff checks. Use
`--exercise-retirement` for the manual and batch paths. A passing hosted
smoke check does not establish the 128-row gate. Use the
[isolated dataset procedure](history-performance.md) and record final
results in the release notes. Keep all native evidence private.

## v0.1.6 clean-install release evidence

v0.1.6 requires a [clean isolated installation](protected-setup.md), not a compatible upgrade from v0.1.5. The prior instance is preserved or retired separately; do not import its history. See [R1–R7](ACCEPTANCE_MATRIX.md#v016-release-criteria-clean-install-breaking-change). Publication and an actual Mac cutover are separate actions.

### Independent review follow-up

The review fixes change runtime code. Earlier timing and CI evidence below
applies only to the identified commits. Repeat the candidate checks before
publication. The updated package fixture checks malformed ZIPs and actual
wheel tampering. Rollback now requires an active v0.1.5 task to finish,
then verifies the original daemon's queue, receipt, cleanup fence and
execution count after restart. The earlier fixture checked only the offline
installation and doctor output.

### Earlier candidate with intake and observation changes

The tested commit is `7192f0ea46b71694a04b03c43c9d4b6e6099eee0`, tree
`a60020011efd5ce09fab952603eb8980af6fd8e1`. Two independent builds from
the same isolated Mac checkout produced byte-identical ZIPs. The
[push package job](https://github.com/git-ksk/pueue-admission/actions/runs/52923593298/job/163855835566)
produced the same SHA-256, `6b0e9bd1fda6834aba5dea74dea6654c97c26eb28999f5950875736c6e12f1cd`.
Use this checksum only for that candidate.

[Push CI](https://github.com/git-ksk/pueue-admission/actions/runs/52923593298)
passed all three jobs after retrying jobs that did not acquire a hosted Mac.
The [regression log](https://github.com/git-ksk/pueue-admission/actions/runs/52923593298/job/163855835582)
records 556 regression and 341 custody tests. The package fixture preserved
the previous installation, refused a nonempty queue, verified offline rollback
and exercised a fresh protected lifecycle. With a nine-job cap, three
archive/remove/refill cycles allowed 12 total executions.

[PR CI](https://github.com/git-ksk/pueue-admission/actions/runs/52923598312)
passed the same three jobs on GitHub's merge checkout
`f0580102bf41671657f00d9a4658086917483444`. Only the unassigned regression
job required a retry. Both suites passed with the same counts.

The isolated Mac passed R6 with the same ZIP. After creating 128 native
history rows and restarting the fixture, the uninstrumented driver alternated
two routes. Each row count below is the number present before that trial.
The deploy cases used a harmless marker command. All six payloads ran once,
returned exit 0 and left no cleanup fence. Each keyed retry returned the
original ID both before dispatch and after completion.

| Route | Prior rows | Outer intake (s) | Dispatcher (s) |
| --- | --- | --- | --- |
| Direct deploy | 128, 130, 132 | 10.400, 10.514, 10.780 | Not applicable |
| Keyed unit | 129, 131, 133 | 11.963, 12.054, 12.211 | 5.486, 5.528, 5.648 |

All intake trials completed within the 20-second producer budget and met
the separate outer CLI target of under 15 seconds. The dispatcher stayed
below 8 seconds. Guard reported no warnings. The stricter N10 targets
remain open. Intake medians exceeded 10 seconds, keyed intake peaked above
12 seconds and median dispatch exceeded 4 seconds. These sequential samples
do not establish fixed-size latency, N200 performance or live acceptance.

### Earlier candidate before intake changes

The tested runtime revision is `995f751655d3b3067eae175c6d8cffceb109f31b`, tree `7f95686ef180cfc69e1fbce4260683a08c84db79`. Its reproducible macOS arm64 CPython 3.14 candidate ZIP has SHA-256 `ffb7836d411562f6116dc54dbaa8642d6089a05ec5145b665f65b80eb4088673`. This is the **tested candidate** digest, not the checksum to use for a distinct publication commit.

- [Push CI](https://github.com/git-ksk/pueue-admission/actions/runs/52910132887) passed all three jobs at the exact tested head `995f751655d3b3067eae175c6d8cffceb109f31b`. Separately, [PR CI](https://github.com/git-ksk/pueue-admission/actions/runs/52910138191) passed all three jobs from GitHub's synthetic merge checkout `e4486b9aa8834670f54ec796701b73e61f135fad`. Hosted logs record 555 regression and 336 custody tests, prior-asset refusal, offline rollback, installed genesis/doctor and fresh lifecycle, and three real retirement/refill cycles. The Mac focused suite passed 73 tests, including ACL changes on an already opened descriptor, and the installed package passed six dependency-import controls.
- The uninstrumented Mac R6 run started at 128 genuine native history rows and added six once-only successful executions at prior counts 128–133. Each final payload had a verified exit 0 and no cleanup fence, and the keyed routes returned the same ID without a second run. The isolated run finished successfully.

| Uninstrumented native route | Outer intake (s) | Dispatcher (s) |
| --- | --- | --- |
| Direct deploy, three cases | 11.978, 12.240, 12.261 | Not applicable |
| Keyed unit, three cases | 14.118, 14.196, 14.363 | 5.857, 6.008, 6.079 |

All intake samples met the <15-second outer performance target and completed successfully under the internal protected producer's 20-second budget, with the separate 30-second outer observation ceiling. Dispatcher passed the unchanged <8-second limit. The stricter N10 margin targets did **not** pass. Stage profiling is diagnostic only; no native N200 or live acceptance is implied.

### Publication commit verification

If the publication commit differs only in documentation, verify its exact Git diff and verify **every source member and pinned wheel member** (bytes, digest, size and mode) against the tested artifact before carrying forward the native timing evidence. Do not use the previous ZIP as the release asset. Rebuild from the exact publication commit, verify reproducibility and members and record its own manifest revision and checksum. Check exact publication-commit CI and the returned GitHub tag/asset readback separately. A runtime source, wheel, fixture-policy or packaging change needs the applicable test rerun, not a documentation evidence transfer.

## v0.1.1 verified protected-delivery dependency package

This is the **limited prerequisite** of #38 for #41, not a completion of
the full #38 v0.2.0 publication/migration scope. A reviewed commit is
packaged from exact Git blobs (not the working tree), including package
code and the explicit file custody provider and setup command,
pinned source lock, and the independently verified official
macOS arm64 non-free-threading CPython 3.14 wheels. The deterministic
ZIP uses fixed member order/time/mode and records exact version, commit,
platform, source file SHA-256/size/mode, and wheel SHA-256/size/license.
Obtain the artifact SHA-256 and revision from the trusted reviewed build
separately; a self-described archive manifest alone is not authenticity.

| Official PyPI wheel (exact filename) | Bytes | SHA-256 | License / PyPI provenance listing |
| --- | ---: | --- | --- |
| [cryptography-51.0.1-cp39-abi3-macosx_11_0_arm64.whl](https://pypi.org/project/cryptography/51.0.1/#files) | 4064259 | 2dee44de9454b6530a36f2eb8cc4945c4240b9c5684f6196b19500c5ab647fff | Apache-2.0 OR BSD-3-Clause; provenance listed |
| [cffi-2.1.1-cp314-cp314-macosx_11_0_arm64.whl](https://pypi.org/project/cffi/2.1.1/#files) | 184962 | 661c298b4821edebead0c91edd2b00374d67ad7c5a1f7a91d4442633b79d6a72 | MIT-0; provenance not listed |
| [pycparser-3.12-py3-none-any.whl](https://pypi.org/project/pycparser/3.12/#files) | 62600 | a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e | BSD-3-Clause; provenance not listed |

Official PyPI artifact metadata was checked for exact filename, size,
digest and non-yanked status on 2026-12-25. Listing provenance is not an
independent attestation verification; these are fixed reviewed file
digests. The earlier isolated experiments used 46.0.5; the candidate
updates to 51.0.1 after reviewing the
[PyCA changelog](https://cryptography.io/en/51.0.1/changelog/) and later
security corrections, with exact older/newer synthetic ciphertext
compatibility tests. Recheck supported wheel versions and security
advisories before actual publication.

With a private, exact wheelhouse containing only those three verified
files, use the reviewed source and full commit ID:

```sh
python3 -B resource_package.py --repo "$(pwd -P)" \
  --revision "$reviewed_commit" --wheelhouse "$private_wheelhouse" \
  --output "$private_artifact"
```

The test environment installs the locked local wheels using
`python -m pip --isolated install --no-index --require-hashes
--only-binary=:all: --no-deps --find-links ... -r
requirements-encryption-macos-arm64.txt` in a disposable virtual
environment. The package includes the managed file provider, explicit setup command and
protected-only owned-helper marker/guardian; no native Keychain helper,
source-only test fixtures or research runners are distributed. The package installer itself uses validated offline wheel
extraction into a generation-private directory; no pip, network, global
Python modification, shell startup, key generation, daemon, live credentials
or service configuration is needed at installation time. Paths,
permissions, exact members/hashes, duplicate and symlink archive
entries are validated. Owner read-only generation files and directories
prevent accidental modification; the doctor checks the whole inventory
against the retained artifact and its previously verified digest.
Coordinated same-UID replacement of all package files and the stored
digest is not a cryptographic provenance guarantee.

The package mode is an explicit alternative to the existing flat source
installer:

```sh
python3 -B install.py install --target "$private_target" \
  --artifact "$private_artifact" --artifact-sha256 "$reviewed_sha256" \
  --revision "$reviewed_commit" --confirm-offline
python3 -B install.py doctor --target "$private_target"
```

The doctor reports exact version/revision/artifact digest, verifies
private dependency origins and versions, linked OpenSSL, and a harmless
AEAD/HKDF self-check. Source-only opaque fixtures remain unavailable
in the installed package. New installed delivery is protected or HOLD;
the artifact alone never initializes or activates custody or authorizes any existing queue.

An explicit verified artifact is required for a package upgrade; an
ordinary source upgrade cannot silently downgrade a package generation.
The previous flat manifest and source generation remain valid readers,
but switching to/from a package still requires the documented offline
producer freeze/drain/private daemon stop and conservative cooperative
state guard. Installed package files and every dependency are verified
before the atomic symlink switch. A pre-switch interruption preserves the
previous active generation; a post-switch sync uncertainty keeps the
owner-only pending switch journal for inspection, not automatic retry or
rollback. An unfinished stage, switch link or switch marker blocks
subsequent operations; the installer does not delete unknown evidence.
If final marker-removal fsync fails, the owner marker is recreated only
with no-overwrite semantics when possible; any uncertainty still reports
a HOLD requiring explicit inspection of the current generation/state. Active/parked/ambiguous
registrations, busy known lifetime/health/launch locks, malformed or
orphaned direct **and** keyed waiting/launch/pending/exit evidence,
unsafe configuration/index/lease/journal or protected delivery lineage hold
the switch. The exact protected marker or root presence also fences upgrade,
rollback and uninstall, even before enrollment or first protected history.
Never remove protected state to bypass the fence. The reviewed package installer uses a pure strict schema-1 compatibility
validator matching stock #40 launch/exit checks and comparing all exact
native attempt, generation, owner and terminal-wait fields in the
private state. It does not import/execute the active flat generation or
its historical bytecode cache, nor query the native client. Unknown
schema/generation/identity or competing tokens for one native incarnation
hold the switch, and the test compares the pure validator to stock
positive and malformed identities. The active source/manifest/inventory
is independently reverified. The package rechecks cooperative lock
identities and authority/receipt proof immediately before switching.
Missing historical outcome evidence is a hold, not fabricated
terminal status; the caller still has to establish the actual native
producer/drain boundary. Existing state is never reset. A raw-only
drained namespace can explicitly roll back to a retained validated flat
generation; protected lineage must not be given to an incompatible
reader. The flat reader retains its existing unsigned manifest and
`__pycache__` compatibility; that is not the new immutable package
guarantee. This checkpoint proves old flat ↔ exact 0.1.1 package
compatibility only, not rollback to another unknown dependency package
version, or adoption of historical raw native tasks lacking receipts. Human-confirmed offline state is still required: cooperative
locks/record checks cannot prove external native producers and timers
are stopped. Unrelated manual native stashes are not adopted or changed.

A disposable owner-only file provider and actual isolated installed Pueue
integration passed the limited #41 cases: independent noninteractive read,
exact native direct and keyed park/restart/dispatch, protected diagnostics and
missing/permission/tamper holds. Broader #38 packaging/migration, compatible
protected-state transitions, external producer inventory, grant/export/prune
operation, real deployment and publication approval remain separate gates.


## v0.1.1 acceptance and publication boundary

The code accepted in [PR #56](https://github.com/git-ksk/pueue-admission/pull/56)
was merged at revision `09cc93ac296fd5e2c24f524fc0d487427c1d6635` with tested
source tree `c531434be8256d5f27965397cb4093694b770d13`. The exact reviewed tree
passed the following isolated checks before merge:

- 327 regression and 82 custody tests (409 total), including actual payload
  outcome preservation, early helper exit and changed native identity before
  main launch. Seven existing native Pueue 4.0.5 checks also passed.
- Verified dependency package and native installer lifecycle checks, including
  historical flat-source compatibility and blocked protected downgrade; 26
  protected delivery and nine protected output native cases passed.
- A real disposable protected Pueue scenario executed the main child once
  with exit 0, then lost its supervisor (native result 75). The directly
  owned helper received pipe EOF, required bounded termination and was reaped.
  Recovery held the next parked task while proof was incomplete; two matching
  locked samples archived the exact lease after the guardian and helper were
  absent. The same waiting native task ID ran once and succeeded; the unrelated
  helper and manual stash were preserved, with no replay or observed plaintext
  fixture canary in persisted surfaces.
- The required PR regression check passed, and the branch push native check
  passed. The optional duplicate PR-native check was cancelled before test
  execution; it is not counted as passing evidence.

This is isolated acceptance for #40, #41 and the explicitly owned direct-helper
scope of #42, not proof of automatic cleanup for arbitrary detached processes,
protected adoption of historical raw payloads, full #38 completion or migration
of a live shared Mac queue. Protected state remains explicitly activated,
fail-closed and non-downgradable; historical plaintext is not rewritten.

The tested source-tree evidence does not itself publish a release. For the
release commit, verify main CI, rebuild from its full Git revision and verify the
artifact/checksum and published tag through the release process above. Public
release status and exact released assets are recorded in GitHub Releases.

## v0.1.3 acceptance and publication boundary

This candidate follows the v0.1.2 release gate (#63–#65). Its exact scope is opt-in cooperative detached-worker lifecycle (#61), bounded orphan recovery (#67), bounded protected observation (#68), registration-index reliability (#69), atomic state publication (#70), cooperative startup deadlines (#71), and bounded protected dispatch with exact pre-release intent recovery (#73). Unknown or arbitrary vendor-owned detached processes must still HOLD: no automatic adoption, signal, replay, lease deletion, or guarantee of third-party logger cleanup.

Require all of the following before treating the seven issues as accepted:

- Full source regression and custody suites; existing isolated native checks, protected delivery and output, and actual direct/cooperative helper scenarios.
- Two fresh locked orphan-recovery samples and synthetic protected history scaling, including the unchanged dispatcher tick budget and protected task observation at small and large history sizes. Observe-only timeouts and invalid receipts have fixed reasons and do not authorize retries.
- Registration-index boundary and accepted-history recovery tests, including failures before/after publication and preservation of unrelated histories and the registration journal. State publication fault/cleanup tests must preserve the existing fence on uncertain writes.
- Deterministic cooperative startup boundary tests for all phases and the overall budget, delayed worker/proof success, malformed or conflicting markers, and timely durable readiness before main launch. Direct-helper behavior must remain compatible.
- Protected dispatch and pre-release intent recovery with 38 and 100 authenticated history rows under the actual unchanged eight-second tick, bounded full observations and no enqueue in the recovery tick. Verify same native ID on the following normal tick, stale/changed authority, deadline and before/after release failures, and a real isolated native recovery scenario at 38 native rows with 37 authenticated revoked stashes (no unrelated payloads launched). The synthetic scaling tests cover dispatched/Done histories at 38 and 100; neither substitutes for the controlled installed update. No repair of an unknown or already-released intent.
- Exact v0.1.2 → v0.1.3 compatible package acceptance retaining queue, custody and history. Verify the prior release tag and its source tree; both hosted and local release acceptance verify the actual published v0.1.2 ZIP's checksum and all 38 source manifest entries against that tagged tree, including the embedded revision, and build the candidate from its exact reviewed commit and the pinned wheels.

The final reviewed implementation in [PR #74](https://github.com/git-ksk/pueue-admission/pull/74) was squash-merged at revision `8d206948e1425c65e842fa6d336003bc1014b3da`, with the exact tested source tree `a73f7085b75edbd116fc5ba0f557ca2898a45acd`. Independent review and both [branch push CI](https://github.com/git-ksk/pueue-admission/actions/runs/52459293733) and [PR CI](https://github.com/git-ksk/pueue-admission/actions/runs/52459301742) passed regression (including custody), native Pueue, and the compatible-package gate. The compatible gate used the actual published v0.1.2 ZIP, verified its SHA-256 and all 38 source entries against the prior tag, and passed protected delivery/output, owned helper, ordinary package lifecycle and compatible update acceptance.

A separate [hosted diagnostic](https://github.com/git-ksk/pueue-admission/actions/runs/52458009361) reproduced same-parent rename permission failure for an inactive 0500 staging root (errno 13), while the 0700 control completed. The reviewed correction shares one publication helper between the ordinary and protected-compatible installers: a durable pending marker precedes a temporary root-only mode change; the exact root is re-sealed and the whole generation verified before existing activation steps. The previous active generation and staged descendants are never chmodded by this helper. Publication uncertainty retains the existing pending-operation hold; no automatic rollback or retry is authorized. The final hosted compatible-package gate passed with this correction.

Independent review, isolated acceptance, public release and a controlled live update remain separate gates. No live update is implied by isolated acceptance or a release tag. Verify main CI on the final release commit, rebuild the official package from its full Git revision and verify the artifact/checksum before publication as required above. The source-tree acceptance record does not itself publish a release; exact published tags and assets are recorded in GitHub Releases.


## v0.1.4 acceptance and publication boundary

The eight-issue candidate scope is #75–#80, #82 and #84. Evidence from
previous releases remains historical; this candidate has its own gates:

- Full existing source regression/custody and native Pueue acceptance, with
  separate independent review. Keep the dispatcher eight-second budget and
  intake fifteen-second budget.
- Real isolated native overflow of exactly 33 authenticated unscheduled
  protected stashes: previous same-ID receipt is retained, new capacity
  denied, phase-only recovery changes no native rows or execution evidence,
  and a later normal tick independently selects one original task without
  replay. Preserve the existing 38-row native and synthetic large-history
  pre-release recovery checks. Unverified/foreign/34-stash overflow is HOLD.
- Shared read status and telemetry scale/parity at 0/8/40/100 history rows;
  bounded contention/timeouts, complete atomic telemetry rollback and
  retained prior sample. Explicit valid timing denominators, strict wait
  receipt handling and batch 1/5/10 protected results; parked diagnostic
  failure must not change dispatch.
- Registration retirement: native candidate-owned preparation tick retains
  both journal and private marker, second fresh proof retires both without
  native enqueue/registry changes, third normal tick runs the original ID
  once and independently observes child exit zero. Fault tests include early
  incomplete writes, marker/file sync uncertainty, marker-only restart,
  corrupt evidence, changed custody and prior release, with no extra scans
  or deadline expansion.
- Verify the actual published v0.1.3 asset against its exact tag and all 38
  source manifest members, then build this candidate from its exact reviewed
  Git revision with the pinned dependencies. Run the existing compatible
  old/new package acceptance under one isolated native daemon, including
  prior terminal/parked/interrupted-before-record history and the new
  committed retirement scenario. Historical older inventories remain
  readable but cannot authorize direct older-source compatible upgrade.

Publication and a controlled live update are separate: rerun required main
checks on the final revision, verify the exact package artifact and checksum,
and publish only after all release gates have succeeded. Do not imply that
any existing installation has been updated from isolated acceptance.


## v0.1.5 acceptance and publication boundary

The narrow candidate scope is #86. The existing fifteen-second intake
budget and every registration, custody and recovery fence remain unchanged.
Independent review and complete prior regression are required. In addition:

- Compare exact protected post-bind row/contract evidence and scan counts
  with the earlier path, with mixed synthetic history and a genuine
  isolated native daemon retaining at least 103 older authenticated rows.
  A normal keyed request must complete intake within the existing budget,
  return the original ID on a same-request retry, and execute once with an
  independently observed successful payload and no cleanup fence.
- Validate an independently interrupted post-bind request with the existing
  same-ID reconciliation, and a pre-bind interruption that leaves the
  unstarted original native stash and durable journal held. Identity,
  contract, custody or evidence drift remains HOLD; do not replay.
- Verify the actual previous v0.1.4 package against its exact source and
  artifact pins; preserve the original daemon, task identities, encrypted
  custody and registry/index through a controlled compatible update.
  Published artifact verification and a separately authorized local
  prerelease update from an exact verified previous package are distinct.

The formal release requires the ordinary required CI, review and exact
artifact/checksum gates. The scope does not include a new cancellation
protocol or general history compaction.
