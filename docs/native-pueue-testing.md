# Native Pueue transition, restart and ordering checks

This check exercises real Pueue 4.0.5 client and daemon processes, separately
from the mock-backed admission regression suite. CI pins and verifies both
arm64 macOS binaries from the [upstream 4.0.5 release](https://github.com/Nukesor/pueue/releases/tag/v4.0.5).
The check itself does not download binaries or connect to an existing daemon.

With the corresponding binaries already installed, run:

```sh
python3 -B tools/native-pueue-restart.py \
  --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued
```

Use absolute paths and honor any local host resource admission policy. The
test runs the native daemon in the foreground with a private temporary HOME,
Unix socket, config, state, and isolated subprocess environment. Every
queue command names that private config and the test checks the daemon
and socket identity before using it. It uses small bounded fixtures and
only stops the daemon and tasks it created; never point a test at your
normal queue.

### Additional v0.1.1 checks

Use a disposable environment with the pinned wheels from the
[release procedure](releasing.md). Run the protected fixtures with an
owner-only umask so the daemon socket and intermediate directories are
private from creation. Each command creates its own temporary namespace.

```sh
(
  set -eu
  umask 077
  for suite in protected-output protected-delivery; do
    python3 -B "tools/native-pueue-$suite.py" \
      --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued
  done
)
```

These fixtures use synthetic custody and local payloads. They exercise
output grants, export, expiry and delivery without enrolling a Keychain
item. The cancellation suite also uses a harmless deploy-class payload
with an independent helper. It checks that the original payload result
survives a cleanup hold and that both recovery samples match its attempt.

For the offline package lifecycle check, use a local checkout containing
pre-protection commit `c1d363ab29a143609400706a002d077c2457d012`.
The fixture reads the original flat commands and modules from that Git
object. A shallow clone may lack it. Supply the private artifact's
absolute path, verified digest and exact packaged revision.

```sh
(
  umask 077
  python3 -B tools/native-pueue-package.py --repo "$PWD" \
    --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued \
    --artifact "$private_artifact" --sha256 "$reviewed_sha256" \
    --revision "$reviewed_commit"
)
```

The legacy worker can look up a matching request before upgrade. After
upgrade, status must still show its original result. Until the owner
activates protected delivery, even the same submission must return 75
and leave the native queue unchanged.

### Restart and ordering

The check verifies that:

- A queued task can be stashed without occupying the only execution slot.
  Stashing a running task is rejected; an owned running fixture can be killed.
- A stashed task remains stashed, with the same ID and identity, after a
  graceful daemon shutdown and restart.
- Enqueuing that ID leads to one observed launch. A second daemon restart
  retains the terminal success; another enqueue is refused and does not
  launch the payload again.

This is one repeatable native transition/restart case for
[#7](https://github.com/git-ksk/pueue-admission/issues/7). It does **not** test
the ledger, dispatcher restart, ambiguous registration, lease
reconciliation, crash-time process ownership, or host reboot. It is not an
exactly-once guarantee or authorization to run against production. See the
[release gates](releasing.md) for the remaining acceptance.

## Native dependencies, priority and callbacks (#12)

CI also runs a separate fresh-queue scenario with one execution slot.
The [Pueue 4.0.5 upstream changelog](https://github.com/Nukesor/pueue/blob/v4.0.5/CHANGELOG.md)
documents native dependencies, priority and the completion callback. The
following observations are for **native** Pueue commands, not managed
admission guarantees:

| Isolated native scenario | Expected observation |
| --- | --- |
| Dependent is queued while its prerequisite is stashed | An unrelated witness succeeds; the prerequisite and dependent do not run. An explicit enqueue of the same prerequisite ID leads to one recorded launch of each, prerequisite first. |
| Prerequisite exits 1 | Dependent becomes terminal with a dependency-failure result; its payload does not run. |
| Two runnable jobs are queued while the single-slot group is paused | On group resume the higher numeric priority runs first even though added second. |
| Highest-priority job is manually stashed in that group | Group resume leaves its stash and identity unchanged; neither group resume nor runnable-job priority releases it. |

**v0.1.0 decision:** do not pass native dependency or priority flags
through the managed submission interface. Native IDs and results alone
do not express managed request identity, prelaunch eligibility, fairness,
cancellation, or whether a job has already launched. A high native
priority is not permission to skip admission. The managed dispatcher
only considers a never-started stash with an owned, authorized record;
the existing regression suite checks that ordinary manual stashes are
not selected. Group resume in this test is not force-start by task ID.

The extension does not install, modify, chain, or depend on the operator's
Pueue completion callback. No callback is configured for these test
queues. Completion notifications would at most be optional wakeup hints
in a later version; a missed or duplicated callback must not make an
admission or recovery decision. The periodic reconciliation entry point
in the [M1 contract](m1-contract.md) remains authoritative, including
during dispatch freeze. This evaluates the native behaviors and release
scope for [#12](https://github.com/git-ksk/pueue-admission/issues/12);
it does not establish managed/native integration or callback acceptance.

## M1 ledger and an unacknowledged native registration (#7, partial)

This stacked prototype adds a separate scenario to the same pinned 4.0.5
CI job. With those client/daemon binaries available, the local entry point is:

```sh
python3 -B tools/native-pueue-m1.py \
  --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued
```

The test commits request identity and registration intent to the actual SQLite
ledger before a real `add --stashed` in a fresh, single-slot private queue. It
discards CLI output before the coordinator can record a task ID. A new
read/reconciliation subprocess is given an authenticated `status --json`
snapshot, reopens the ledger, verifies the outstanding intent and records the
unique stashed task's numeric ID and creation timestamp only when the token,
label, effective command, working directory and group agree. Creation must be
within the intent/observation interval; subsequent observation of the same
ID and creation timestamp must agree. A witness can run while the stash waits.

The fixture checks zero matches, a missing creation field, inconsistent
command/cwd/group, and two identical correlated stashes. All hold the
original intent with no additional native registration or execution. It
then writes a dispatch intent and **explicitly** enqueues only the proven ID
on the positive case. Exactly one payload marker is observed. A graceful
private daemon restart and a fresh controller do not replay the terminal
task, even with the ledger left at dispatch intent.

A second fresh queue tests **actual process death at a known registration
boundary**. An owned registrar subprocess commits the intent, invokes a real
native stash registration once, and receives a successful native response
in memory. An ID-free native-receipt rendezvous exposes only the logical
request ID. The child then waits before entering its receipt write path.
The harness sends SIGKILL only to the subprocess it owns and verifies its
signal exit before allowing reconciliation. The ledger must still contain
only the registration intent. A new reconciliation process recovers the same
native ID from the isolated queue without another registration. A witness
uses the free slot, one explicit enqueue writes exactly one payload marker,
and a graceful private-daemon restart retains terminal state. A later
witness and a refused enqueue of the terminal ID check that it does not
replay. The snapshot is taken after the prior client completed; this test
does not infer mutation quiescence from a unique snapshot alone.

Together these add ledger/native evidence alongside the wire-loss probe in
the [M1 contract](m1-contract.md). Neither test wires M1 into the production
dispatcher, uses the active daemon, implements timed polling, or proves
snapshot/mutation atomicity against other writers. The first fixture discards
the acknowledgement at the controller boundary; the second kills a registrar
after a completed native add but before a receipt transaction. Neither
covers a still-outstanding transport mutation, a mid-commit process kill,
sudden host failure, cancellation races, uncertain enqueue with unresolved
reservation, the production launch boundary, process-ownership
reconciliation, or lease cleanup. These registration scenarios alone do not
satisfy the focused native integration acceptance or the rollout gates.

### Isolated one-shot dispatcher boundary (partial #7)

The controller-death case now calls the checked-in
`resource_m1_dispatch.dispatch_once` instead of dispatching directly from the
test. This development module has no CLI or default backend. In the private
single-slot fixture, its caller explicitly provides exclusive cooperative
authority, a fresh complete snapshot of the owned daemon with its incarnation,
and an enqueue operation for that same endpoint.

The module reads the actual verified SQLite request projection, its acceptance
fingerprint and preceding registration intent. Only one exact
ID/creation/argv/cwd/group/label/token match in the stash can proceed. Distinct
ledger requests claiming the same native ID, token or label hold before the
module contacts the native queue. The only tolerated neighboring tasks are
verified terminal rows or exact indefinite stashes: a timed stash could
automatically run and therefore blocks dispatch. An unresolved projection in the namespace, an occupied slot or inconclusive native
identity stops before enqueue. It records and resolves the exact dispatch intent
and its durable fixture reservation, then rechecks ownership before
enqueue and observes the result afterward. The SQLite transaction ends before
any native command. Uncertain commit, failed observation or uncertain native
response will not cause another enqueue or registration. Intent and reservation
are intentionally left in place after **both** success and uncertainty until
separate terminal and archive corroboration can release them.

A third native scenario actually enqueues the owned fixture and then discards
the successful reply at the fixture authority boundary. It checks one execution,
the retained reservation, and no native retry after reopening the ledger and
restarting the private daemon. Unit tests separately exercise changed daemon
identity, malformed identity proof, lost commit acknowledgement and unresolved
namespace projections.

### Durable fixture capacity across two requests and controllers

A fourth scenario creates two independently accepted requests and two real
indefinite stashes in the private one-slot queue. Each controller command runs
in a fresh subprocess against the same ledger. A transactional projection scan
and reservation append are serialized in SQLite; a separate cooperative native
lock still protects observation and mutation. No SQLite write transaction
spans a native command. A unit test separately presents two stale idle views
and checks that only the first SQLite claim is accepted.

The first enqueue's completed response is discarded. The second stash remains
unstarted, including after the first owned task is cancelled in Pueue: a bare
terminal response cannot release a reservation. In this fixture only, the
payload has no descendants and writes an owned launch receipt containing its
PID and registration token. Two unchanged native terminal observations and
matching archived receipt plus confirmed PID absence allow a separate
controller to commit a release tied to the original dispatch. Missing archive,
wrong request, or changed daemon incarnation still holds. The next controller
pass dispatches the second existing native ID once; after gracefully restarting
the private daemon, no controller replays either payload.

This does not implement an end-to-end production authority (H3/H4): the isolated
harness exclusively owns the endpoint, starts every controller, and explicitly
invokes cancellation, archive creation, and controller passes. Neither a native
snapshot nor a terminal result proves arbitrary interrupted operations or
detached children have quiesced. Fixture receipt and archive checks are not the
production supervisor/lease/cleanup protocol (H5/H6), and no never-launched
release, cross-incarnation recovery, host reboot, automatic scheduler service,
or capacity policy for other classes is implemented. Keep the broader integration
gates open; this is not production authorization or an exactly-once guarantee.

### Isolated handoff through the existing supervisor and orphan recovery

The supervised scenario uses the same owned fixture launcher as the native
cancellation/recovery test. It imports the existing supervisor, lease writes,
locks, process observations, and orphan recovery. Only the status adapter is
bound to a private socket; all launcher and lease files are in the private
configuration and HOME. Both requests use the fixture `unit` group, which has
one native slot. Existing default-group and standalone recovery cases still run.

After the first managed job launches, the harness observes its real supervisor
and payload birth identities. A native cancel returns Killed without freeing
the M1 reservation. The harness records the digest of the actual orphan bytes
after confirming they belong to that worker, and the original orphan recovery
archives those exact bytes. Another controller checks the original archive and
the recovery audit under the real gate and slot lock, completes file and
directory fsync, and compares the current native status and actual process
absence against the archived checks. Missing audit or a mismatched
archived lease holds the second job in its original Stashed state. Only the exact
archive allows a release; the next controller then starts the second supervised
task once. A private daemon restart does not replay either task or affect an
unrelated manual stash.

This uses the existing cooperative supervisor in a separately wired test
namespace, not an installed dispatcher or production release path. It covers an
already-launched cancellation in the original daemon incarnation only. It does
not establish safe release against an unknown incarnation, changed kernel
boot, unobserved detached children, or the never-launched case, and it does not
install timers, change resource policies, or connect the M1 ledger to live
intake.
