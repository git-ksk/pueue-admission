# Staged migration, drain and rollback acceptance

This is an acceptance plan for v0.1.0, not an installation recipe or
authorization to act on a shared or production queue. Run the rehearsal
only in a private HOME, state directory, configuration and socket with
a disposable Pueue 4.0.5 daemon. The repository snapshot is not the
installed deployment. A passing rehearsal is separate from approval to
switch binaries, paths, installed services, or resource policy.

## Inventory before any switch

Record the producer owner and pause/resume control, entry point and
version, class/profile, native group and job identity, schedule/callback,
expected acknowledgment, and state reader for each lane. In private
evidence, correlate the task's ID and creation time with its
registration/generation and launch/lease records. Record `unverified`
when a producer, configuration, or acknowledgment is unknown; do not
infer absence from an empty poll. Do not record credentials, argv,
labels, raw paths, environment values, or log bodies in public evidence.

| Lane | Coverage and what must be frozen |
| --- | --- |
| Managed unkeyed review/unit and profile review | Repository ordinary submissions use direct native registration and numeric IDs. The park freeze is not an intake gate for these callers. Pause each scoped scheduled and on-demand producer at source. Treat the profile opt-in separately: it is not compatible with keyed intake and its marker is not a global freeze. |
| Managed keyed review, unit, build, heavy, emulator, simulator and parked dispatcher | A valid park freeze stops new keyed registrations and dispatch ticks; a previously recorded, exactly matching key can still be looked up in a healthy registry. An unresolved registration/reconciliation remains a hold. **Explicit park registration is not frozen**; quiesce its producers as well. A scheduler service being absent in one sample does not establish no future tick. |
| Unkeyed dedicated build and compatible heavy build lane | The build-route freeze redirects future build registrations to the compatible heavy lane. Already queued or running jobs are unchanged. Pause producer submissions separately when draining; account for both route generations, not just dedicated builds. |
| Unkeyed heavy, emulator, simulator and deployment | Treat as independently scoped producers; neither freeze blocks them. Maintain capacity/overlap rules and separate deployment authorization. No real deployment or privileged workload is suitable as the migration canary. |
| Legacy Guard/parallel, direct native CLI, callbacks and approved maintenance | These are not governed by the repository freeze markers. Keep unrelated work and its owners' procedures intact; inventory and explicitly pause any producer that can affect the migration namespace. Leave maintenance/callback behavior unchanged. Do not turn a manual stash into managed intake or assume a callback demonstrates launch. |
| Unknown / external schedules and tool integrations | Obtain an owner-confirmed inventory and pause boundary before switching any real route. Missing authorization, missing evidence, or an unclassified writer to the affected namespace is a **NO-GO**, not permission to stop it. |

A bounded, read-only macOS sample on 2026-12-19 verified installed
managed submit, status, park and legacy compatibility entry points.
The local policy records the scoped freeze and compatibility routes plus
a maintenance exception. Local scheduler metadata showed interval
registrations for dispatcher and telemetry; it did not verify scheduler
invocations or all external producers. The installed class limits and
pilot state were not used as repository release defaults. Automated
coverage below is for the isolated snapshot, not an attestation that
every installed caller has migrated.

## Freeze → drain → canary → rollback

1. **Freeze new affected work at the source.** Identify a scoped owner
   and retained prior implementation/configuration and schema readers.
   Capture read-only baseline observations: daemon identity/version,
   affected groups, queue and registry state, launch/lease/recovery
   evidence, and the identity of manual stashes/unrelated jobs. Then
   quiesce the affected producers. Apply only the documented scoped
   freeze interfaces for the rehearsal. Read the resulting state back;
   an unsafe or unreadable marker, failed durable freeze, or unresolved
   ambiguity aborts. The freeze marker checks ownership, mode and file
   identity, not marker contents. Do not pause a whole group or daemon
   to simulate subset freeze.
2. **Drain original work under its original owner.** Wait for known
   accepted work to become terminal and for verified cleanup. Do not
   cancel, move between groups, delete, enqueue or restart another
   owner's job. Affected Queued, Running, Paused, unresolved lease,
   ambiguous registered/dispatched records, or parked work without an
   owner-approved disposition keep cutback on hold. A controlled
   fixture may authorize one explicitly chosen deferred request later
   as the canary, never the whole backlog. Manual stashes need not drain;
   verify identity and state unchanged, and keep unrelated jobs under
   their owners' controls. Choose a bounded observation window; expiry
   means hold with evidence preserved, not schedule or replay.
3. **Admit just one canary.** Only after fresh evidence, authorize one
   harmless owned foreground fixture with a known identity in the
   intended route; leave affected external producers paused. Match its
   native job identity, authorization, launch evidence, and actual
   terminal result. Require exactly one fixture execution, no unexpected
   native adds, and unchanged protected/manual task identity and state.
   Ambiguous enqueue or completion is a hold. Same-key lookup is only
   status of the existing request, not authorization to run it again.
   The rehearsal's one-tick release and marker archive are fixture
   mechanics, not a public unfreeze command or a live procedure.
4. **Cut back only when proven safe.** Reapply the relevant freeze and
   verify it. Observe the affected route drained again, no unresolved
   registering/dispatching state, terminal task identity and sufficient
   evidence for the compatibility reader. Preserve the original
   namespace and all registry/lease/receipt/retirement records; never
   reload an old copy of live state or create another request to get
   past a hold. Exercise the retained compatible route with a *new*
   harmless fixture only after the prior one is known terminal. Record
   stable same-key history, no duplicate execution, and unchanged
   unrelated jobs/stashes. Do not unpause a real producer in the rehearsal.

`resource-status` and `resource-status --json` provide observation, not
authorization. `NO_FENCE_OBSERVED` does not mean process health or
admission clearance; a missing/inconsistent sample is not proof of
absence. Use the [supervision and recovery guide](supervision-recovery.md)
for unresolved ownership, preserving operator fences. Do not use
`resource-submit audit` as a read-only probe: it may reconcile leases.
Exit 75, missing receipts, and unknown native history never permit retry
of a possibly launched payload.

## Rehearsal acceptance checklist

Use the repository harness with verified matching Pueue 4.0.5 binaries;
the harness owns its socket, configuration and HOME:

```sh
python3 -B tools/native-pueue-migration.py --pueue /path/to/pueue --pueued /path/to/pueued
```

- **Scoped freeze:** existing owned work stays on its original route;
  unknown new keyed requests are refused during a healthy freeze; the
  exact existing key remains observable. Record rather than disguise
  unkeyed/explicit-park bypass of the freeze. Build fallback receives only
  new affected registrations, never a rewritten old job.
- **Hold:** known managed queued/running/paused or unresolved work,
  conflicting or absent identity/receipt evidence, or an interrupted
  registration prevents a switch. This is separate from a legitimate
  unrelated manual stash, which remains untouched.
- **Drain and canary:** original work reaches its authoritative terminal
  state without re-enqueue; the one canary runs on its original native
  identity once. Take a fresh observation before any rollback decision.
- **Rollback rehearsal:** affected lane returns to a retained compatible
  entry point, not an older binary. A separate new fixture succeeds after
  drain; historical requests are not replayed. After private daemon
  restart, prove retry/lookup of terminal history does not run either
  fixture again. Before/after compare protected task identity and state.

## Evidence and remaining release gates

The [native Pueue checks](native-pueue-testing.md) cover queue transitions,
daemon restart and no replay; the migration rehearsal additionally exercises
the staged compatibility boundary. Record baseline and final native
observations, the exact tested commit and Pueue version, affected route
and frozen rejection, drain/hold outcomes, fixture execution count,
compatibility results, and independent review. Preserve originals in the
private fixture; the public report should use counts/outcomes only.

A graceful restart of the **private Pueue daemon** does not verify
restart of an installed dispatcher or a Mac reboot. Before any broader
rollout the maintainer must separately approve and verify all real
producers, actual workload canaries and host restart, deployment
authorization, binary/configuration rollback with compatible state
readers, and the remaining admission/fairness/release gates. A
compatible-route rehearsal is not proof of safe in-place downgrade or
a production rollout GO.

## Source-only legacy epoch lookup boundary (#38 prerequisite)

`resource_legacy_routing.py` is a read-only decision helper for a future
owner-controlled migration bridge. It is not a shipped bridge, daemon switch,
activation command or permission to start work. It reads the original legacy
registration index and per-task records with bounded, strict owner-file and
identity checks, preserves the exact legacy request-hash formula, and compares
them to a caller-supplied native status snapshot. Only sanitized old native
identities, fingerprints and state/result enums remain in the view; raw native
argv, label, path, environment and diagnostic text are not copied or returned.
The old native result is **not** an observation of the actual payload exit.

A future bridge must hold its migration gate, freeze producers and the old
dispatcher, prove drain, preserve the original queue/history and stop the old
daemon before accepting a protected epoch. It may pin the digest of the exact
sanitized view in its separately authorized epoch record. The decision helper
can then identify an unknown keyed request as a *protected candidate* only if
the epoch and view pin agree, the legacy freeze/registration evidence is intact,
and all old native work is terminal or an unscheduled stash. Missing/conflicting
records, active work, unverified parked identity and unresolved journals are
HOLD. A caller-supplied view/pin alone cannot establish owner authority or daemon
absence; those gates remain outside this source-only helper.

An existing legacy request ID always remains HOLD, even when its exact old
request hash and native identity match. Its old state, when verified, is
qualified by the legacy epoch and never returned as a bare ID of the new queue.
A changed request or unknown native identity never authorizes a replacement.
No unkeyed legacy request is inferred to be new. Protected request registration
and admission, legacy numeric-ID observation, global entrypoint/timer/maintenance
coordination and actual shared-queue cutover are separate acceptance steps.

Strict drain is the default. An exact, separately reviewed quarantine may
only account for two recognized historical unkeyed terminal record shapes
without a native creation field (their stored native command fingerprint and
worker token must still match) and an authoritative keyed revocation whose
native row is missing, whose token is absent from every other native identity,
and whose token has no waiting/launch/exit or recovered-lease archive evidence.
Exact revoked unscheduled stashes are also included in the reviewed set and
remain untouched. At most one exact historical pair of unregistered direct
terminal rows sharing a worker token is reviewable, only if neither native ID
nor token is registered and neither row has a parked marker. No old identity
is adopted or its result inferred. A registered token, nonterminal/parked row,
third member or second duplicate group remains hard HOLD.
Every review item contains only its fixed classification and canonical
record/native-projection digests (an explicit missing-row sentinel when absent,
or an unregistered-token digest and exact pair projection for the direct pair);
the set and its digest are bound to the entire frozen snapshot, including native
terminal enqueue/start/end timestamps. Review rejects additions, omissions,
altered rows, nonreviewable duplicate worker tokens or changed pins.
An unverified ordinary registration, unknown old state, active work or a
revoked token with execution evidence is not a reviewable exception. Even in a
reviewed quarantine, all known legacy keys and unkeyed attempts remain HOLD;
there is no old payload result inference, record repair or replacement ID.
Only the external, separately authorized migration bridge may attest to the
review and hard-stop the old producers/daemon. This module cannot do so.

### Source-only host route prototype

`resource-migration-route` is shipped in the protected package candidate,
but is not installed as a global host selector or automatically activated. It does
not write a selector, stop/start a producer or daemon, make a new queue, modify
a legacy record, or change installed command names. An operator must separately
prove freeze/drain, stop the old generation and all bypass producers, retain
the original history, and review the exact legacy snapshot before selecting
the protected generation. A selector is an attestation, not proof that these
external steps actually occurred.

The private selector directory is under the registered login HOME at
`.local/pueue-admission-route` (0700). Its existing owner-only empty
`handoff.lock` (0600) identifies one lock inode; readers hold a shared lock
through the direct private manager child, and a future coordinated transition
must hold an exclusive lock on the same inode. Every selected configuration,
activation marker, package/link, legacy snapshot and selector writer must
participate in that exclusive lock protocol; uncoordinated writers invalidate
the cutover contract. The facade additionally revalidates the selected config
and activation before the direct manager child. This is cooperative protection,
not a defense against malicious actors with the same UID. Missing, closed, invalid or
changed selection holds without fallback. The 0600 selector pins the selected
immutable installed package, config, activation marker, frozen legacy view
and optional reviewed quarantine digest. `legacy-native.json` contains just
the normalized projection reviewed during freeze, not a copy of raw history.
The original legacy registry/index is read and revalidated under the lock.
Any changed or ambiguous legacy evidence holds. Do not alter the old native
history or reopen its daemon.

The allowed producer interface is `submit KIND --label LABEL --request-id ID
[--disk-mib N] [--min-free-gib N] -- COMMAND ...` for ordinary keyed classes,
and ordinary deploy without a request ID. Existing keyed identities are
never replayed; unkeyed deploy retains its existing one-attempt semantics
(no automatic retry, especially after an ambiguous return). Special profile,
CloudRef, parallel and explicit internal worker options remain unavailable.
The facade uses the private manager HOME while explicitly preserving the
registered login HOME for the protected payload. A fixed package-supported
Homebrew CPython invokes all manager scripts, including Guard; a caller
virtualenv or PATH cannot choose that interpreter. Only the existing environment
allowlist is passed, and payload PATH, arguments and work directory are unchanged.

Other fixed routes: `guard [--min-free-gib N] check`,
`submit audit` (ordinary audit), `tick` (park service-tick),
`park-status`, `status [--json]`, `telemetry collect|report`, and
`maintenance poll|tick|plan` (fixed separately authorized policy only). No
arbitrary native/guard-run command is accepted. Each route uses the same
private generation. Native task observation is epoch-qualified:
`observe legacy status ID` exposes only historical wrapper metadata;
`observe protected status|log|wait ID` emits only the fixed native/payload
receipt summary. Here log is not native stdout/stderr, and wait is bounded
observation of native Done, not proof of payload success or permission to
replay. Keep explicitly authorized output exports separate; use the receipt
payload-exit and cleanup fields, rather than a bare numeric ID or wait code,
for result verification.

Before deployment, update/fence direct Homebrew Pueue, old scripts and all
other producer/observer entrypoints; the source facade cannot intercept them.
The existing direct native status/log/wait stream is not format-compatible
with this observer. Do not silently direct a legacy numeric ID to a new queue.
A protected-generation canary, maintenance routing, exclusive transition,
stopped-daemon evidence, rollback and timer/swap telemetry readiness remain
separate operational requirements.

### Operational cutover order (not performed by the source prototype)

Before considering a real host switch, use one explicitly approved
maintenance window and operator. Record the exact candidate package digest,
revision, legacy deployment identity, and preflight/rollback evidence. Treat
the steps below as gates, not permission to execute unreviewed commands.

1. Install the exact package into a fresh, owner-only **private manager
   HOME**, offline, without replacing the legacy global entrypoints. Prepare
   but do not activate the new endpoint. Review the ordinary workload
   estimates, class capacities, overlap policy, disk threshold and registered
   login HOME. Do not copy credentials or replace the login HOME.
2. Inventory and pause all old producers, callbacks, dispatcher, telemetry
   and maintenance writers. The legacy park freeze alone does not stop
   all direct producers. Read back the freeze, drain all active/queued
   work, resolve or hold unknown leases/journals; preserve manual/revoked
   stashes rather than activating them. No forced task or process cleanup.
3. Capture the **complete** old registry and native terminal/stashed view
   under that fence; inspect the exact historical exclusions and explicitly
   pin any reviewed deny-only quarantine. Stop the old owned daemon and
   prove the stopped endpoint/disabled producers before introducing the new
   endpoint. Keep its original native records, registry, logs and history
   unchanged. Store only the normalized projection in the private route
   directory. Do not generate a replacement old history.
4. Under the one host handoff lock, maintain the route **CLOSED** while
   preparing the new private endpoint and configuring its explicit
   activation. Validate the private package, config, socket/authority and
   deployment. Keep the legacy daemon stopped and legacy producers fenced.
   Do not make an old/new dual-active queue. Verify the frozen old registry
   and normalized snapshot pin again; reject any new drift.
5. Switch the single global producer entrypoint and each read-only observer
   to the same verified generation. Only after that fencing is complete,
   use a controlled `PROTECTED_ACTIVE` selector and a narrowly scoped
   synthetic canary to verify the actual keyed submit, dispatch, same-ID
   lookup, protected payload exit and cleanup fence, legacy deny, explicit
   generation observation and ordinary deploy simulation. A failed or
   ambiguous canary requires a closed selection, not a blind retry.
6. Establish the new dispatcher and telemetry services on the same
   generation, including the configured host/swap sampling readiness.
   Adapt the fixed disk-maintenance producer separately with an owner-only
   policy, authorized fixed targets, resource arbitration and no arbitrary
   cleanup/output path; verify its own synthetic acceptance before enabling.
   Resume ordinary producers only after all required gates pass. Keep
   direct native mutation and raw old/native log consumers fenced; verify
   each actual task using the epoch-qualified receipt and any independently
   authorized output evidence.

If any condition cannot be demonstrated, remain closed; do not signal
unverified processes, modify old history, change request IDs or fall back to
the legacy daemon. Before **any** rollback, stop new intake and producers,
drain the selected protected queue, reconcile its complete request identities,
leases and unresolved outcomes, preserve its history and custody, and prove
the new daemon stopped. Re-selecting old intake would require an explicit
reverse migration plan covering new request identities; simply switching a
symlink would permit replay. No automatic downgrade or reactivation of old
jobs is provided by this prototype.
