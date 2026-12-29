# Isolated opaque payload experiment (#41)

The first three research slices were not wired into resource-submit. The
latest checkpoint is **source-only and explicitly fixture-gated** (see below);
it is not installed or enabled for production.
It does not remove the current rejection or change any real queue, auth,
admission, scheduling, process recovery, or credential policy. It is an
increment toward [#41](https://github.com/git-ksk/pueue-admission/issues/41),
not issue acceptance. It uses only synthetic input on a disposable native
Pueue 4.0.5 daemon and a private test key.

## What the experiment checks

1. A raw, stashed control task shows which command, original command, label,
   cwd and client environment fields Pueue actually persists. UI redaction
   cannot erase bytes already saved in the native queue.
2. A separate queue gets a fixed worker stub and fresh opaque token, with
   generic label and private non-payload cwd. The test registers the stub
   **stashed**, checks the exact returned native identity, then seals the
   payload. After a graceful daemon restart, explicit enqueue is the only
   normal release in this fixture.
3. The worker validates the fixture's private configuration/endpoint and
   matches exactly one running stub, checking command, original command,
   native cwd, label, group, task ID and creation timestamp. The token is
   not execution authority. The authenticated envelope is bound to the
   fixture namespace, fixed route, token, task ID, creation timestamp and
   configuration digest. It contains byte-exact POSIX argv, cwd and env,
   including empty arguments and UTF-8 and non-UTF-8 bytes. The worker uses
   those bytes directly, not command string or shell interpolation. To
   distinguish runtime-injected environment fields from admission changes,
   the fixture compares its complete observed child environment against a
   direct launch under the same synthetic env map and interpreter, as well
   as checking the exact supplied values.
4. An owner-only regular file in a private directory holds the envelope.
   Cryptography's AES-256-GCM API provides authenticated encryption with
   a fresh 96-bit random nonce per seal. The PoC uses a new random key
   per fixture, not a production key store, and does not claim a production
   nonce/key-rotation policy. New records are synced and published without
   replacing any existing token record. The one-shot launch claim must be
   created and synced before invoking a child. A partially written or
   uncertain claim does not grant permission to rerun.
5. Successful bytes reach the child once; a wrong binding, missing record,
   modified ciphertext or replay is held. A separate unit test checks
   competing claims, invalid paths/types/permissions, tampering and fsync
   failure. The fixture discards child stdout/stderr before Pueue can see
   them; the child's harmless marker is a count, not a payload log.
6. The test scans actual status and persisted state (including gzip state
   and any fixture backup/log files present) for its synthetic canaries.
   The scan is confined to generated native data/state/envelope files and
   fixture daemon logs (also manager receipts and audit logs for the second
   slice), not every file on the host. Backup absence is not evidence of
   hypothetical backup protection.
   It tests normal release, daemon restarts, and a deliberately repeated
   launch in the disposable queue. It does not infer concealment for an
   unobserved surface from a UI-only check.

## Run only in an isolated development environment

Use an isolated virtual environment with Python 3 and the optional
[Cryptography AEAD library](https://cryptography.io/en/46.0.5/hazmat/primitives/aead/);
the PoC was authored for `cryptography==46.0.5`. Do not install it into the
resource manager or add it to a live Python environment. Use the usual
host resource policy for tests. The unit probe and native probe are opt-in,
not new production or default CI dependencies.

    /absolute/path/to/venv/bin/python -B -m unittest discover -s tools -p test_payload_envelope_poc.py -v
    /absolute/path/to/venv/bin/python -B tools/native-pueue-payload-envelope-poc.py \
      --pueue /absolute/path/to/pueue --pueued /absolute/path/to/pueued

The native harness creates an empty temporary HOME, its own Unix socket and
state directory, and checks the endpoint belongs to the test daemon. It
never uses the default Pueue socket. No real resource job, credential,
live key, keychain, network SDK, or deployment is involved in the fixture.

## Before production integration

- Keep existing resource, cwd/repository, group, config, auth, readonly
  profile and typed Cloud Run reference validation. Integrate all direct,
  keyed, parked, legacy and parallel paths. Use the authenticated actual
  cwd and argv for existing guards, never the stub's safe cwd. Do not make
  a token or a raw CLI log a bearer authorization. Validate what env the
  current routes already allow; do not pass the caller's whole environment.
- Introduce a durable registration intent and authorization boundary for
  stash, binding, release, cancellation, lost acknowledgment, restarts and
  idempotency. The experiment's explicit stashing is a registration safety
  barrier, not a proposal to change deploy deferral or auto-replay policy.
  Define conservative HOLD and reconciliation for ambiguous fsync, key
  unavailability, and a crash between claim and execution; never auto-retry
  an uncertain attempt. Preserve the separate result/lease contracts.
- Plan independent custody for a durable scoped production key or a
  validated runtime reference. Do not copy the fixture key design into
  production. Specify retention, deletion, rotation, rollback, safe
  recovery, and future bounds. Durable exact arbitrary input after restart
  and no persistent key/reference or protected input storage cannot both
  be guaranteed. A same-UID actor with access to both envelope and key is
  outside this test's isolation guarantee.
- Native metadata is allowlisted, not sanitized with pattern matching:
  no original argv, raw cwd, free text label/reason or input environment.
  The experiment uses a generic label and does not implement protected
  history retrieval. Production needs a decision about diagnostics and
  output retention; arbitrary child output cannot be both completely
  preserved in normal history and guaranteed free of undisclosed secrets.
  Drop/limit it or keep approved private diagnostics outside native logs.
  Existing queue data, manual native calls, operator shell history, process
  listings, payload-owned logs, and unrelated backups are not retroactively
  protected by this design. Do not test with live credentials.
- Remove credential-pattern execution rejection only after the integrated
  admission/worker wire and all actual persistence surfaces are covered.
  Prove exact payload and existing authorization behavior against accepted,
  rejected, interrupted and restarted jobs in isolated native environments.
  Keep request ID, deploy scope, #37, #39 and the existing production
  install/version gates separate.

## Second slice: direct build lane seam

The separate opt-in tool `tools/native-pueue-envelope-direct-lane.py`
uses a v2-specific, authenticated context: native task identity, keyed
request alias, keyed payload proof, actual resource configuration and
policy digests, fixed class/estimates and fixed synthetic approval scope.
HKDF separates the encryption, request-alias and payload-proof keys.
A durable alias reservation precedes the native stashed add, and a
non-overwriting sealed/bound record must exist before release. A duplicate
reservation holds, including after an uncertain native add; the fixture is
not an operational registration reconciliation or key provider.

In the isolated build-only lane, the worker verifies the actual opaque
native row, inspects the bound payload, and projects that authenticated
one row into the existing worker's expected in-memory format. The normal
`resource-submit v2-run` Python entrypoint, admission, recovery, pre-launch
receipt, lease, and supervisor are then used. The projection itself is
not passed back to Pueue; the existing supervisor gets the real argv and
cwd, exact synthetic env, and dropped child output after a one-shot
claim. The test key provider accepts only a private disposable fixture
Home. No normal installed command or default route is modified.

The direct lane proves only one opaque build task (not concurrent opaque
peers or parked/deploy and not privileged readonly review overlap). It
retains unknown-peer rejection and does not grant any new worker
classification in production. Host probes in the disposable daemon use
deterministic test values, while outer managed tests retain real admission.
A low-resource fixture is held by existing v2 admission before launch;
the same native job can continue when the synthetic headroom changes.

    /absolute/path/to/venv/bin/python -B -m unittest discover -s tools -p test_payload_envelope_lane.py -v
    /absolute/path/to/venv/bin/python -B tools/native-pueue-envelope-direct-lane.py \
      --pueue /absolute/path/to/pueue --pueued /absolute/path/to/pueued

This does not establish production-safe request reconciliation, concurrent
opaque cwd resolution, key storage/custody, installed distribution,
readonly-profile integration, free-text label retrieval, legacy route /
parked route migration, full output-handling policy or all-route
acceptance. In particular, same-UID deletion of claim markers, directory/
backup rollback and loss of all durable state are outside the fixture's
replay guarantee. It checks raw and individual Base64 synthetic canaries
within present fixture artifacts and actual native state and logs, not all
arbitrary transformations, storage media, host or third-party output.
Neither #41 nor any rollout gate is closed by this test.

## Third slice: keyed park and restart seam (not rollout-ready)

The opt-in single-build fixture adds the actual existing
`resource_park.auto_intake`, `register_locked`, `tick`,
`resource_dispatch.dispatch_once`, and worker authorization path to the
direct worker experiment. Its explicit in-process adapter replaces the
native add/enqueue/state surface, persists a keyed request alias and
payload proof rather than a raw request ID or unkeyed raw-input hash, and
uses a separately derived HMAC fingerprint for the legacy registry's
identity fields. Only the opaque worker stub with a generic label and
private non-payload cwd/env crosses the native queue boundary. The
actual argv/env/cwd are authenticated, the synthetic direct and parked
approval scopes differ, and only the fixed synthetic input is allowed.
This is source checkout behavior, not the installed registry/index path.

The fixture is designed to check low-headroom park, daemon restart while
stashed, same-request retrieval rather than re-registration, denial of
changed synthetic arguments, automatic release via the existing dispatcher
tick on restored headroom, actual worker/receipt/lease completion, and
a replay attempt in the disposable native queue. Independent disposable
queues inject a lost add acknowledgement after binding (journal retained, no new add)
and lost enqueue acknowledgement (dispatch intent retained, no second
enqueue). A separate unapproved native release exercises the original
worker authorization boundary; no claim or payload execution is allowed,
and the existing reconciliation holds the changed row. These are application-level lost-response simulations, not a
claim that OS crash / disk rollback or real production recovery has been
accepted. A different request, multiple simultaneous opaque jobs, the
production request-index and #40 changes, install/migration, deploy,
privileged readonly profile, cancellation/recovery of uncertain outcomes,
and real key custody are not covered by this slice. It never automatically
reconciles a lost response or launches an uncertain new attempt.

    /absolute/path/to/venv/bin/python -B tools/native-pueue-envelope-park-lane.py \
      --pueue /absolute/path/to/pueue --pueued /absolute/path/to/pueued

Canary scans use raw and individually Base64-encoded synthetic data,
label and request ID in the observed native data/log/backup/status and
manager registry/receipt surfaces. The source fixture remains an
experiment only. Remove redundant experiment code or replace it with
the final installed integration's actual acceptance paths before release.

## Source-only integration checkpoint (after #40)

The shared AEAD envelope and context implementation moved from two
experiment-only modules into `resource_payload.py`. That module is
**not in the installer inventory**; the existing manifest and offline
rollback contract are unchanged. Only an explicit hidden source checkout
fixture flag can import the optional cryptography dependency. An installed
generation refuses the flag without importing the module. The default
CLI, credential rejection, existing secret reference route and keyed park
implementation are unchanged.

The direct single-build probe now submits through the real
`resource-submit` CLI and invokes the real `v2-run` worker entry. It
requires the owned disposable fixture HOME/endpoint, exact fixed
synthetic input, fixed class/estimates and test approval, and the
authenticated native group/config/policy/task identity. It keeps argv,
cwd, environment and free label out of native registration. The worker
uses an authenticated in-memory row projection to preserve actual cwd
compatibility/admission checks and the original worker launch fences.
The one-shot claim occurs in the existing #40 native-attempt verification
hook, before the final config/health/admission fence and actual spawn;
the fixture re-opens and authenticates with the current test key after
native projection immediately before claim. This checks key continuity,
not atomic revocation against same-UID replacement after the final read.
A bound stash has no release authority: an authenticated, non-overwriting,
fsynced release intent is required after the final stash identity recheck
and before enqueue. A manual enqueue of a bound-only stash must hold;
uncertainty after the actual enqueue remains a conservative hold, not a
retry authorization. Actual native start/enqueue
evidence and recorded payload exit are checked; the replay test requires
both an unchanged outcome and no second execution. The deterministic
resource pressure probe is fixture-only; the outer managed job retains
real host resource admission. Key change while delayed is a HOLD, not
a retry.

This remains a source-only candidate, not a usable public feature.
The earlier parked adapter was superseded by the shared source-only
implementation described below; its historical evidence remains bounded. Later production work
must replace the test provider and fixture constants with independently
validated custody, package the optional dependency and inventory with
backward-compatible verification/rollback, handle every supported route
and multi-peer state without in-memory-only adapters, and decide how to
retain or discard arbitrary output safely. No current credential filter
is removed, no live key or environment is created, and no installed
configuration or queue is changed.

The source fixture checks exact private directories and config, typed metadata,
and pins client/PID/socket identity for the process lifetime. It still trusts
the disposable same-UID test harness; a hostile same-UID process with access
to the endpoint/key/state or rollback of those files is outside its proof.
There is no production key custody or daemon identity claim. Synthetic raw
and individual Base64 scans include the actual source fixture request proof
input and captured submitter stdout/stderr as well as the earlier park canaries.


## Generic direct and keyed source-only integration (after #49)

The previous standalone parked adapter is removed. The actual
`resource_park.auto_intake`, `register_locked`, `tick`,
`resource_dispatch.dispatch_once` and `worker_authorized` paths now use
explicit native delivery seams activated only for the verified disposable
source fixture. The stock registration journal, registry, dispatching
phase, recovery, admission, #40 native-attempt outcome and #49 idle
lease handling are retained. The keyed registry receives a keyed request
contract digest covering context as well as protected payload proof;
same request with changed bytes, label, class or estimates is not a
second task. A dispatcher release authorization is published durably only
after the existing dispatching phase has been saved. The direct and
keyed release authorities bind their separate route scopes.

The common versioned serialization includes exact POSIX argument, cwd,
environment and label bytes; NUL and invalid environment entries are
rejected. ENV is canonicalized by sorted field names; raw label is
inside AEAD, never a native free-text field. The source fixture's
read-only test-key provider validates an explicit key ID/version and a
durable, non-overwritten key continuity witness. A replacement or
unknown key holds even after a terminal native row is gone; an absent
witness with existing registration/envelope/receipt evidence cannot be
initialized over. This is not protection against coordinated same-UID
deletion/rollback of all durable state, or atomic key revocation.

The native tests use harmless fixed fixture executable routes with
generic synthetic argument/env/cwd/label variants. They exercise a
direct build and keyed unit/build jobs with the actual dispatcher;
same-key/different arguments and estimates, unknown add/enqueue reply,
manual release without dispatch authorization, cancel before launch,
abrupt worker exit after durable claim, restart and replay hold are
tested. Observed fixture payload exit evidence remains separate from
the cleanup/launch claim. This is not a real crash-power-loss guarantee.
All child output is discarded before reaching normal native logs; raw
and individually Base64-encoded synthetic canaries are scanned in the
observed fixture history/storage and submitter output.

No ordinary mixed legacy/native queue is adopted by the source fixture:
it holds a row that lacks the authenticated opaque envelope. The actual
existing resource and authorization predicates continue to operate on
the authenticated in-process row representation. Production provider
and key lifecycle, multi-route migration/compatibility, installed
manifest/index and crypto distribution (#38), approved bounded
encrypted diagnostic retention, and complete real-environment acceptance
are still required. No installed/default behavior or credential filter
is changed by the opt-in feature path; this is not production GO.

The keyed native acceptance also checks the exact #40 launch/exit records
against native enqueue/start times and the waiting result, and ensures
restarts cannot change the first exit evidence. The abrupt-claim fixture
checks #49 idle tick preserves the starting lease and launch receipt;
missing key-continuity evidence is not reinitialized over old history.
The parked claim rechecks the keyed request contract and original registry
fingerprint/phase immediately before consumption.

## Finite route-coverage checkpoint A

All entries below are source-only/disposable; nothing is enabled in an
installed generation. The queue's existing credential filter is not
removed. This table intentionally distinguishes compatibility of old
accepted work from introducing a new opaque producer.

| Existing entrance | Source-only contract / test | Production readiness |
| --- | --- | --- |
| v2 direct non-deploy | Generic encrypted payload, exact class/group/estimates, native waiting/claim/outcome and replay denial | Pending custody, package, migration and real acceptance |
| v2 keyed non-deploy | Existing registration journal, request-contract digest, dispatching authorization, actual unit/build worker and #40/#49 fences | Pending custody, package, migration and real acceptance |
| Readonly review profile | Existing exact readonly argv predicate, no keyed/profile combination, keyed command identity in lease, fixed harmless fake Codex with private exact wrapper | No actual model/API use; production profile acceptance pending |
| Deploy with Cloud Run references | Existing typed reference-only manifest validation; reference digest authenticated and rechecked, SDK logging flags preserved, fixed harmless private fake SDK, no request ID or automatic retry | No real SDK/deploy; raw deployed credentials remain forbidden |
| Already accepted legacy heavy-run/review-run | Dual-read native rows without interpreting them as opaque; actual legacy workers under the original Resource Guard/lease checks on the disposable queue; old rows never converted or replayed | Existing historical raw native fields cannot be retroactively protected; no new opaque legacy producer |
| Parallel/opportunistic | Explicit opaque opt-in HOLD: separate primary identity, compatibility, actual Guard, memory/disk estimates, reason, extra-child lease and worker need one jointly validated delivery contract | Not implemented/accepted; default route unchanged |
| Cancel/restart/rollback | Existing six native suites, opaque cancel and claim interruption/restart evidence; no re-authorization of an older native task | Installed package/rollback and actual rollout remain B/C gates |

The reference-only manifest is an existing owner-private **input** file
containing typed reference names, not actual secret values. The fixture
checks its exact owner/mode/type/content and excludes solely that exact
input file from the delivery-output scan. Native status/state, backups,
logs, manager registry/receipts, opaque payload storage and captured
submitter output continue to be scanned. The input is not a promise of
concealment from its owner or same-UID access. The fake SDK does not
contact Cloud Run, Secret Manager, or any remote service.

Opaque projected rows have an internal marker set only after authenticated
envelope resolution. Old native rows have no such marker and keep their
original interpretation; a malformed opaque wire holds instead of
falling back to old raw argv. Direct and keyed release/claim checks and
all existing authorization/config/resource predicates remain distinct.
Production multi-route migration, full old/new concurrent peer semantics,
private key custody, approved bounded encrypted diagnostic retention,
distribution and installer compatibility (#38), and all-route real
acceptance are separate outstanding gates. Parallel remains an explicit
finite blocker, not a claim that every entry is ready.


### Native first-attempt and SDK fixture hardening

A release intent is not reusable permission for a later native attempt.
The source worker first validates the private endpoint, exact safe stub,
native ID/token/group and running enqueue/start evidence. Before any key
lookup, it creates an owner-only, no-overwrite, fsynced attempt
observation marker. This is a conservative denial fence, not execution
authority. After the envelope and release intent authenticate, it
publishes a separate authenticated entry record before entering the real
worker path. Claim rechecks that record against the original attempt.
A second native in-place restart is denied even if the initial attempt
failed before a normal waiting, launch or payload-exit receipt (for
example key unavailable, corrupt envelope, reference drift, or
deployment headroom rejection). The proof assumes the owner-only state
remains available; complete loss or coordinated same-UID rollback is
not claimed to be safe.

The reference-only fixture validates its fixed harmless command, cwd,
private fake executable and exact reference root **before** reading the
typed input. It executes only the absolute private fake SDK with a
private HOME, PATH containing solely the fake SDK directory, and the
existing SDK logging suppression flags. The checked wrapper identity
and bytes are rechecked at claim (no fallback to any real SDK if missing
or replaced). This is an isolated code/endpoint trust boundary, not an
atomic guarantee against hostile same-UID mutation between final
verification and the OS spawn. The reference manifest is revalidated as
the exact private source input before each delivery-artifact scan.

Reserved opaque native label, exact source worker prefix or explicit
opaque marker identifies an opaque candidate. A missing or mismatched
marker is a HOLD, not a legacy raw fallback. Native tests include each
candidate shape and explicit unsupported parallel opt-in rejection.

## Finite custody checkpoint B (two-generation mock, not installation)

The opt-in source lane now models an explicit read-only key-provider
contract: current encryption key selection and exact key-ID/version
decryption. Existing v1 envelopes retain their original AAD/wire and
key interpretation. The private, owner-prepared synthetic v2 rotation
witness is authenticated using a separately derived continuity domain.
The exact key ID/version is part of the existing authenticated context.
Only a new request selects the current encryption generation. An
existing request uses its original intent's version, so alias and
request-contract hash, native identity, release, claim and outcome
continue across a graceful restart; changing the old request's actual
input or estimate does not create an alternate job.

The fixture uses the original v1 key as a compatibility identity anchor
for alias, proof, contract, native fingerprint and authorization domains.
It is **not** a production retirement scheme: v1 cannot be retired, and
no generation is destructively retired by this mock. All retained,
pending, uncertain and completed evidence blocks retirement until an
accepted compaction/migration contract exists. Production requires an
independent stable identity/authorization key separate from rotating
encryption material. A new encryption generation does not reset any
claim or registration marker. A missing, corrupt, duplicate/ambiguous,
unknown, locked or revoked key record or mismatching ciphertext holds
with a fixed reason; no alternative generation is tried. The mock can
continue decrypting a valid old envelope even when the new encryption
key is unavailable, but the existing queue-wide authenticated projection
may conservatively hold dispatch if any required row cannot resolve.
The synthetic rotation is prepared with the disposable daemon stopped;
there is no claim of atomic live key revocation or concurrent operator
rotation. Missing paired metadata or surviving v2 intent/bound history cannot
silently revert to v1. Unknown records, orphan delivery artifacts, missing
bound-to-intent identity, and directory observation failure conservatively
hold. A reserve-first v1 intent without any bound or payload is allowed
only as an existing registration transaction/unknown add, not launch authority. Coordinated same-UID deletion/rollback of all evidence and
key material remains outside the fixture's guarantee.

For a validated private worker invocation a separate denial-only
invocation marker is created and synced **before** native status lookup,
including when lookup cannot supply an observed attempt. It is distinct
from native observation, authenticated entry, claim, launch and result.
A partial existing marker or uncertain fsync remains a HOLD. The
isolated tests inject interrupted creation, fsync uncertainty and a lost
observation after durable invocation; they retain the original marker,
release and original enqueue/start evidence if observed. An in-place
native restart cannot launch from those retained records and does not
create new launch/exit receipts. This is not a transactional guarantee
across the daemon and worker filesystems: if native execution is never
invoked, the private endpoint cannot be validated, or a crash happens
before a durable invocation marker exists, missing observation is not
proof of non-execution. Do not manually or automatically retry an
ambiguous native attempt. Complete loss/rollback of durable state is a
separate unresolved operational boundary, not permission to reset it.

Run the same isolated direct, park and route probes above; the park probe
now exercises old/new generation jobs, same ID and changed parameters,
graceful restart, exact outcomes, key metadata failures, denial of
retirement, and a failed dispatcher reconciliation that stays held after
key restoration (the same-ID read-only result remains available, but new
intake and dispatch do not resume). The route probe includes interruption before invocation
fsync and loss of the native observation after invocation fsync.

Packaging/custody remains a release gate (#38): the opt-in lab uses pinned
`cryptography==46.0.5` on the test Mac arm64/Python 3.14 environment.
Before enabling a real path, verify a trusted reproducible
binary/dependency distribution for supported Python/macOS/architectures,
declare and validate the dependency before install, and retain explicit
old/new inventory/manifest, upgrade and rollback compatibility without
silently adopting unavailable historical keys. The current installer
inventory and generation rollback have not been changed. No actual
Keychain provider, ACL, sign-in, unattended access, real credential or
production key/rotation is installed or tested. Parallel remains HOLD;
output retention and all-media acceptance remain separate checkpoint C.

## Finite protected-diagnostics checkpoint C

Only the explicit source-fixture supervisor attaches a bounded diagnostic
capture, after the existing durable launch/claim checks. The original
installed/default supervisor options and credential rejection are
unchanged. Both private child output pipes are drained independently in
one nonblocking reader even after the retained **16 KiB per stream**
prefix is full. Raw binary/Unicode output is not passed to Pueue; no
unbounded transcript is accumulated. The reader has a bounded finish,
and an incomplete or unavailable capture is a fixed structured status,
not an instruction to retry or replace the actual #40 payload exit or
cleanup/lease proof. A drain/pipe failure can affect a child's writes
(e.g. broken pipe), so this is a guarantee to record its real observed
exit, not a guarantee that child behavior is independent of all I/O
failures. Preparation is before the final native/config/health/admission
and interruption checks; the quiet DEVNULL fallback is used for a
preparation failure without changing launch authorization. Abrupt process/power loss before diagnostic
publication can lose diagnostics; absence is not evidence of no execution.

A separate AEAD domain uses the exact original encryption generation,
durable anchor continuity and authenticated worker key pin, native binding,
enqueue/start observation, stream, sequence and context for each bounded
encrypted prefix. A replacement key after child execution cannot publish
diagnostics under a different same-ID generation. Owner-only no-overwrite atomic files
are readable only when the authenticated index binds both streams and
their expiry. Partial publication is not readable as a complete capture.
The isolated test-only owner-prepared read permit binds exact native
attempt and expiry, and returns values only to an in-memory test caller.
A missing/expired/mismatched/unsafe permit, unavailable key or corrupt
record refuses access. This is not a real ACL or public retrieval
command; same-UID actors, compromised keys, complete state rollback
and arbitrary caller/child-owned output remain outside the guarantee.
The test's 900-second read window is not a production retention decision;
expiry denies reads, not deletion. No unresolved output reference causes
a key to be retired. Actual owner authentication/authorized viewer,
retention cap/expiry cleanup policy, installed distribution and custody
remain explicit release decisions.

The protected source context decoder now requires every exact versioned
field; omitted key metadata or another defaulted field cannot silently
select a compatibility value. Source-only telemetry derives keyed cwd
and argv fingerprints (rather than exposing unkeyed secret-dependent
hashes). Existing default telemetry is unchanged. The integrated
diagnostic harness uses real source CLI/worker, both output pipes with
binary data and output beyond pipe/prefix capacity, exact synthetic
input including empty/non-UTF-8/Unicode args and an inherited-but-not-
passed env value, actual protected status and telemetry functions,
read-permit/expiry, stream/index/attempt identity and key/ciphertext
failures, rotated old/new key reads, partial publication, preparation
interruption/emergency fence/DEVNULL fallback, key replacement after
drained output, and cancellation/replay with owned child/supervisor
exit checks. Diagnostic history with missing original bound/context
holds instead of reverting to a fresh anchor or earlier generation.

    /absolute/path/to/venv/bin/python -B tools/native-pueue-envelope-diagnostics.py \
      --pueue /absolute/path/to/pueue --pueued /absolute/path/to/pueued

The protected fixture scan covers contents of present files in its full
disposable root: native state/command/label/cwd/env/logs, manager
registry/intent/claim/outcome/lease/receipts/history, telemetry database,
private temp and diagnostics, plus captured submitter and status
output, including gzip and individually Base64-encoded synthetic
canaries. The one exact owner-private typed reference-only manifest
is separately checked as input, not delivery output. The actual
input cwd and fixture key files are owner-private input, not evidence
of concealment from the owner; this scan is not a proof over host-wide
shell/process histories, arbitrary child-owned logs, unobserved backups
or all transforms. Production parallel, real deployment, scoped
custody, identity-anchor retirement, installer/crypto packaging (#38)
and final actual installed acceptance remain HOLD; #41 is not closed.

## Common managed v4 core checkpoint (production activation still disabled)

The historical v3 source-only format is now confined to the non-packaged
`resource_payload_fixture.py` adapter (and its fixture diagnostics module).
The old codec, HKDF domain, native AAD, envelope header and evidence readers
remain unchanged for that test contract. The new installed artifact contains
only the common private-record, AEAD and managed delivery core in
`resource_payload.py`; it does not contain the fixture adapters or their
activation/key/fault hooks. Installed routes and source invocations outside the explicit
private harness still reject fixture activation. There is no installed protected-route flag yet.

Managed v4 binds an explicit owner/application/deployment scope, opaque
identity-key reference and distinct encryption generation reference,
request alias and HMAC payload proof, generation commitment, typed route,
class/group, estimates, configuration and policy digests, protected approval
context, readonly profile, reference-manifest digest and parallel
primary/child binding digests, plus the exact native queue/token/task/birth
identity. Route metadata is not an admission bypass or a new execution
authority: producer release and worker claim require an injected authority,
and the actual route must apply the existing resource, config, lease,
approval, native-attempt and final admission checks. Unavailable custody and
authority default to HOLD; no OS key lookup or generation occurs by import.

A scoped HKDF identity domain derives independent alias, payload,
registration, authorization, telemetry and metadata-authentication keys.
The encryption generation key must be distinct from the identity key by
both identity and bytes. AEAD uses a separate scoped domain, and the v4
header and AAD cannot be read as v3. The owner-only metadata has authenticated
name/context records, independent immutable token reservation and alias
intent, bound, release and entry receipts, durable generation witnesses,
and a one-shot claim. Partial token/alias registration is HOLD; duplicate
token or alias may not create another native row. Old accepted requests
retain their original encryption generation under rotation; new requests
use the current one. A lost or replaced generation, missing continuity,
unknown metadata, uncertain reservation or an old native attempt must hold
rather than be silently re-encrypted, re-registered or replayed. Identity
keys can outlive encryption generations. The custody interface separates
read operations from create/rotate/retire. This checkpoint conservatively
retains every generation because complete route/output references and
authorized retirement have not been accepted; it performs no destructive
retirement and makes no claim about an actual Keychain implementation.

An explicit disposable file-backed mock exercises real source
`resource-submit` direct and keyed park admission/worker entry with the v4
core. Its private owner test marker and scoped mock key files are not
production configuration. Existing v3 route/rotation/output fixtures remain
the compatibility gate. The v4 native test covers same-ID/no-duplicate,
old/new generation selection after isolated daemon restart, exact native
outcome and lease state, no replay and observed native/manager canaries.
The common codec tests cover all typed route contexts, but actual v4
legacy/readonly/deploy/Cloud Run/parallel transport is **not** accepted by
these tests. The placeholder route enum does not yet authorize actual legacy
review-run/default or opportunistic parallel group semantics; route-specific
schema and native transport authority must be established in the next stage. The v4 seam still uses the narrow harmless direct/park source
adapter. Its diagnostics are the earlier isolated bounded capture, not an
authorized production viewer or retention policy. Whole-directory rollback,
malicious same-UID changes, atomic revocation and real OS key ACLs remain
outside these fixtures. No live install, daemon, key, API, policy or default
path changes; #41 stays open until all actual routes, output custody,
maintenance and live acceptance are complete.

## Genuine protected native transport checkpoint (candidate, activation OFF)

The packaged `resource_delivery.py` owns the common native transport,
exact endpoint and queue identity, opaque native wire, protected
registration/release/attempt/claim, mixed native row projection and
scoped approval proof. The disposable `resource_payload_fixture.py`
adapter supplies only the explicitly selected private endpoint's mock
custody, harmless inputs/SDK and controlled resource/fault probes. The
actual existing CLI worker/dispatcher/status/telemetry/admission and
supervision paths use the common transport in that isolated lane.
An installed `--protected` or worker invocation remains HOLD until
actual owner-authorized custody/endpoint, installation and live
maintenance are accepted. Default raw CLI and credential rejection
remain unchanged. No configuration or activation was performed live.

The transport validates actual bytes, bounded encoding, admission/approval
proof and durable reservation before native add. Only after the native
stash identity is observed does it seal the exact input against that
identity, before release. Native rows contain only a neutral worker stub, token and non-sensitive admission
metadata. Release is durable before enqueue. First invocation publishes
a denial fence before native observation; real launch rechecks native
task/birth/enqueue/start, configuration, approval, existing admission,
lease and health fences before consuming the bound payload once.
Unknown direct enqueue acknowledgments retain an immutable missing-ack
hold; no new direct job is registered through that uncertainty. Independent
manager-state identity and per-token witnesses match the envelope identity
and intent; a lost half or unexplained protected or historical manager state
cannot adopt a replacement identity. Native raw and protected token
incarnations plus old registration/wait/outcome evidence are checked before
journal/native registration and before worker launch. Keyed
registration uses the existing journal and dispatcher. Existing legacy
raw request IDs are checked with their original contract before deriving
a protected alias; exact existing requests return the old ID, and changed
inputs hold. Existing native raw rows are never converted or replayed. The isolated
adapter permits only exact approved harmless legacy worker/registration/
enqueue inputs; other manual raw rows are read-only references.
Historical source v3 test codecs remain distinct; new parallel-only
encrypted options extend the previously unshipped managed v4 fixture
format, preserving the existing direct/keyed encoding when absent.

Covered candidate route boundaries: ordinary direct and keyed managed
work, readonly direct profile (combined keyed/profile remains unsupported),
deploy and typed Cloud Run reference-only worker with the approved SDK
adapter, and explicit opportunistic child alongside the existing healthy,
compatible raw managed heavy-run primary. The old legacy heavy-run and
review-run are existing worker paths, not new producer routes (the
ordinary heavy/review producer already selects v2). A parallel child's
reason and memory/primary parameters reside in encrypted route options;
its independent token, exact primary native timestamps and supervisor/
child birth, lease identity and final compatibility proof are bound by
scoped HMAC. No broader primary route, overlapping repository, missing
primary, insufficient resources or unproven ownership is accepted.
Protected extra-slot supervision retains distinct real child and native
outcome records, without interpreting the primary's exit as the child's.
Unknown/abrupt extra-slot lease evidence holds; no arbitrary orphan
termination is authorized by this implementation.

`resource_diagnostics.py` is the common bounded encrypted writer and pipe
drainer. Ordinary native logs receive only fixed diagnostics status, not
raw output; automatic production viewing or retention/permission policy
is not implemented. The non-packaged fixture-only reader/fault adapter
preserves historical coverage. Observation routes expose safe fields and
scoped HMAC digests only; inability to authenticate protected records
holds or reports unavailable, rather than interpreting their rows as raw
jobs. A failed recent telemetry collection cannot mark those jobs Missing
or commit a misleading new sample. The original POC pruned in an independent
transaction; current telemetry commits retention pruning and the full sample
together so a failed collection also preserves the prior committed snapshot.
Actual queued/running/done diagnostic viewer authorization remains a later
retention/inspection gate. Actual reference-only test input remains an owner-private file and
is explicitly excluded from synthetic leakage scanning; native state,
logs, telemetry, manager history, encrypted payload/diagnostics and
captured CLI output are checked. Synthetic captures do not prove arbitrary
same-UID hostile access, complete namespace rollback, actual Keychain ACL
or live service/application acceptance. Actual SDK identity across worker
processes and the live endpoint/configuration are separately unaccepted.
The candidate is not a release.

### Explicit output access and bounded retention candidate (source-only)

The packaged `resource-output` command is **unavailable by default**;
there is no installed authorization or Keychain activation. An optional
source fixture policy emits a separately versioned v5 authenticated
index and stream records, preserving the older v4 capture format.
The candidate policy retains at most 16 KiB per stream (original byte
count and completeness separately authenticated), expires after seven
days, and has a cooperative 32 MiB encrypted diagnostic storage budget.
The synthetic smaller budget tests refusal without eviction. Neither
budget nor TTL is an approved live service policy.

Only an exact native Done incarnation and enqueue/start pair, matching
managed claim, authenticated entered/context/key generation, terminal
waiting receipt, launch and actual child outcome, and no unresolved own
lease/emergency qualify for access. Every stream and complete index
must authenticate and match its digest. Incomplete, expired, replaced,
orphaned, partially pruned and unknown outputs hold. Older v4 outputs
are not opened, adopted, migrated or removed by the v5 command.
The one-time authorization is scoped to the owner, deployment, native
attempt, action, stream and safe destination basename and expires within
120 seconds. Approval issuance exists only in the non-packaged
synthetic fixture; the generic CLI itself cannot grant access.

Explicit export is to the designated private owner-only directory,
0600 exclusive atomic publication and never stdout, shell history,
native logs or telemetry. No overwrite of an existing destination.
Before any plaintext write a signed grant-specific intent records the
exact temporary basename, final name and keyed content proof, followed
by the empty file's owner/mode/inode witness. An interrupted write or
link may retain plaintext in that private temporary file and possibly
the approved final name; neither is an ordinary log or telemetry file.
An unresolved intent/temporary entry fences subsequent export/prune.
Explicit same-grant terminal-bound reconciliation removes only its
exact witnessed temporary inode; a linked final basename is preserved
only after authenticating its contents and never removed by this
command. No re-export or silent adoption after a failure, including a
directory fsync failure; indeterminate identities require operator
inspection. Completed authorized exports intentionally contain plaintext
and their operator retention is separate. The fixture checks exact
binary data, reconciles its own interrupted exports, removes its own
approved files and then scans all ordinary media. The CLI prints only a
fixed structured state.

The shared private access lock serializes capture publication, access
and explicit expiry pruning; the authenticated wall-clock watermark
holds on rollback or uncertainty. The policy marker, directory and configured scope are pinned
within each operation and rechecked before capture/export/prune
commit boundaries; this is not atomic revocation against a malicious
same-UID process. Storage pressure disables new diagnostic publication
without evicting evidence or replacing the workload exit observation.
The 32 MiB limit is ciphertext-record size only, not physical free-disk
admission or a bound on historical metadata/exported files. Filesystem
publication failure can retain partial encrypted records, held rather
than automatically reclaimed. Exact expiry pruning authenticates
all three records and the terminal attempt, persists a one-shot
authorization and prune intent before modification, unlinks only the
three bound diagnostic records with directory sync, then records a
permanent tombstone. Interrupted or partially removed records require
operator reconciliation, not automatic retry. The manager's intent,
claim, lease/history, outcome, identity and encryption key records
are not deleted; old-key retirement remains denied.

This is a cooperative owner-private namespace and source-only mock
authority, not a security boundary against the same UID, an arbitrary
host process, forward wall-clock error, clock witness rollback, whole-storage backup
rollback, or live Keychain policy. A trusted operational clock and
metadata/export retention are still prerequisites.
Global retention/capacity/authorization policy, actual installed
access and maintenance approval remain separate release gates.
