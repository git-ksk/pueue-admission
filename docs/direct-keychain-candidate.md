# Direct file-based Keychain (#41, v0.1.1 release candidate)

This is the protected path for new isolated v0.1.1 installations. It uses
the existing Python managed-delivery lane. The earlier hosted socket/ACL
and Data Protection Keychain experiments remain historical research, not
alternate shipping runtimes. No new cryptographic algorithm, native queue
manager, automatic setup or migration is introduced. See the
[owner setup guide](protected-setup.md).
The local owner and Python worker can see the chosen keys/payload in process
memory. This design prevents plaintext persistence by the manager through
the existing opaque delivery, not inspection of a running process by its
owner, child-controlled output/files, or full rollback by that same owner.

## Owner-prepared endpoint (separate operational approval)

- Exact configured private queue authority: the existing ConfiguredEndpoint
  contract (queue.yml, worker-authority.json, explicit client, owner-only
  directories, socket/PID and config identity); no ambient/default queue.
- Fixed private root under the selected state directory:
  resource-protected-v1, with the pre-created envelopes, diagnostics and
  custody subdirectories (0700), plus output-control and output-exports
  (0700) for the existing v5 retention controls. It is not created or repaired by the reader.
  Its custody directory contains the fixed executable keychain-direct, the
  dedicated queue.keychain-db, and an owner-only operations.lock.
- The explicit owner activation file resource-protected-delivery-v1.json
  is mode 0600 with exactly schema=1, deployment (32 lower-case hex),
  manager_config (current validated config digest), queue_config
  (ConfiguredEndpoint's exact queue YAML SHA256), and helper_sha256 (the
  exact signed executable digest). It contains no key material.
  Missing/invalid activation or surviving protected state without the
  marker is HOLD. Revocation means removing/disablement of the owner's
  activation authority while preserving protected state; no automatic raw
  fallback, state deletion, queue reset or implicit key recreation.
- A later owner-prepared build supplies PUEUE_DIRECT_CUSTODY_HEADER with
  the fixed UID, 16 deployment bytes, exact dedicated Keychain and lock
  file paths. No developer membership is assumed; the exact locally signed
  binary (e.g. stable local/ad-hoc identity, subject to actual ACL acceptance)
  is compiled locally from the exact read-only source and wire header
  included in the verified artifact, then pinned by
  digest, signature verification, owner file/mode and identity
  before private execution. Source without the pins is inert. The native
  helper takes no item/path argv and uses only the explicitly selected
  file-based Keychain, no interactive UI or default search list.
- Initial enrollment is a **separate manual owner operation**: prepare a
  dedicated Keychain, exact generic password item service
  pueue-admission.direct-v1.<UID>.<deployment>, account material-v1,
  non-secret placeholder PUEUE-ADMISSION-ENROLL-V1. Do not alter any login
  Keychain, existing item ACL or search list. The helper never creates an
  item (file-based create APIs may fall back to another Keychain); explicit
  maintenance initialization replaces only that exact existing placeholder
  after verifying its owning chain and empty protected manager/history/
  diagnostics. The default runtime provider has maintenance disabled.
  An authorized maintenance invocation must also hold the manager gate and
  exclude new submissions during the empty-history check/initialization.
- Rotation is a separate owner decision, with the exact previously read
  KeyRef supplied as CAS. Under the helper's exclusive fixed lock it
  appends a fresh generation only if the current ref matches. Historic
  key bytes remain available for existing envelopes; no automatic
  retirement. Both initialization and rotation acknowledge only a fresh
  exact reread from the same explicit Keychain path and item. Legitimate
  database atomic replacement is allowed only on this mutation readback;
  normal reads keep inode/owner/mode continuity. An uncertain response is
  HOLD: inspect read-only identity/current ref and reconcile; do not
  repeat any mutation automatically. Same old rotation ref cannot advance
  twice. Reapproval after signature/ACL/lock/revocation requires the
  owner to verify the exact existing item, helper, namespace and continuity
  before authorizing the fixed helper again; no wildcard ACL grant or
  automatic Keychain unlock, password entry, ACL rewrite, or delete.
  The disposable 8-case Keychain trial verified initial enrollment, noninteractive locked denial,
  reopen, CAS rotation and old-reference continuity with no existing
  Keychain changes. Reapproval of a different helper, reconciliation
  tooling and general-owner onboarding remain separate; the disposable
  installed integration verified one explicitly prepared new fixture.

- Owner activation is explicit and offline: stop scoped producers and
  ticks, verify the exact installed package and dedicated endpoint,
  prepare and check the private directories and pinned helper, enroll
  and verify the fixed item and fresh key references while holding the
  manager gate. Publish the exact 0600 marker atomically and durably only
  after these checks; no overwrite or automatic recreation/rotation.
  Verify activation and the matching endpoint before resuming any
  authorized scoped producer. Failure or ambiguity is HOLD. The marker
  or protected-root presence (including partial or malformed state)
  independently fences package upgrade, rollback and uninstall, before
  a compatible protected transition is implemented. Preserve the old
  generation and entire state; never remove these markers or copy older
  history just to enable an old executable. Package installation and
  broader release packaging are separate acceptance steps.

## Submission and observation contracts

Installed new resource-submit operations, including durable keyed, direct,
readonly, deploy/reference and parallel, select the verified protected
transport or return a fixed HOLD before native add. The existing
environment allowlist and default HOME/PATH are preserved byte-for-byte.
Ordinary protected children also retain the verified Pueue-added PUEUE_GROUP
and PUEUE_WORKER_ID (exact native row and worker values); Cloud Run references
retain the old explicit SDK environment filtering (Pueue 4.0.5
[spawn implementation](https://github.com/Nukesor/pueue/blob/v4.0.5/pueue/src/daemon/process_handler/spawn.rs)).
Final authorization, config, route, queue, reservation, gate, admission and
lease checks remain unchanged. Protected dispatcher inspection reuses
identity/current/historical key reads only in one manager-gate operation;
fresh provider reads reconfirm exact key references/material before
release and enqueue. Recovery and final worker claim are uncached.
Any mismatch or uncertain journal holds, not replay. The existing typed Cloud Run reference option
contract still applies; arbitrary unsupported flags do not become valid
because payloads are encrypted. A valid payload is not rejected just
because a secret-like string occurs in label, command, allowlisted
environment, reason or a syntactically valid request ID. Native delivery
uses the fixed label/worker/opaque token, neutral cwd/env, keyed aliases,
authenticated metadata, encrypted payload and bounded encrypted diagnostics.
There is no plaintext fallback on missing key, lock or ambiguous item.
The existing v5 output capture, owner-private export/prune service, and
16 KiB per-stream, 7-day expiry, 32 MiB budget are connected under the
fixed endpoint. Missing/changed output settings suppress persistence without
altering quiet child exit handling. Issuing terminal-bound grants and actual
export/prune lifecycle remain owner acceptance conditions; no automatic deletion.
Raw manual park submission in an installed environment is HOLD; use
resource-submit with the existing stable request-id contract. Previously
registered legacy raw work may drain only through its existing exact
worker/registry checks; it is not re-encrypted or silently re-registered.
The protected extra route still requires the exact legacy managed heavy-run
primary and heavy lease. Ordinary existing CLI heavy submissions already
produce v2-run and v2 heavy remains exclusive; neither the old nor the
protected ordinary route supplies a new legacy heavy-run primary. This is
the existing concurrency restriction, not a new #41 regression; no widening
of primary proof is performed. Inventory any older or external native
producers separately before migration. Adding a new opt-in protected primary
for parallel use would require a separate approved design preserving the
old-slot/lease contract; it is outside this change.
The historical isolated source fixtures retain their raw compatibility
constraints for regression testing; they are not installed activation.

## Verification boundary

Current candidate: synthetic provider, private-pipe, source entry and
envelope/diagnostic/dispatch/recovery regressions, plus native helper
compile-only tests. An actual disposable locally signed Keychain trial
passed 8/8: exact fixed-item enrollment, locked denial, reopen, CAS
rotation and old-reference continuity, encrypted synthetic capture,
unchanged default/search list and cleanup. A second actual isolated
installed Pueue 4.0.5 trial passed all 9 cases on the corrected runtime:
verified artifact, explicit custody activation, unkeyed direct child,
keyed stash and same-ID/changed-payload checks, owned daemon restart,
single dispatch and exact child exit, encrypted bounded diagnostics
and status/telemetry without observed synthetic plaintext persistence,
locked submission with no native add or child, and fixture cleanup.
No real credential or existing Keychain item was used. The prior
interrupted trial held without replay; it is not represented as success.

These results establish the limited tested installed path, not all
operators' onboarding, ACL/reapproval, grant issuer/actual export or
prune, production deployment, protected-state rollback, every legacy
producer, or all fault scenarios. Release packaging now includes only
the byte-identical necessary native source/header; package verification
and compilation are separate from real custody acceptance. Final CI,
independent review, maintainer approval and operational acceptance for
remaining release issues remain separate gates. No production install,
daemon or queue was changed.
