# Operator guide — isolated v0.1.0 and v0.1.1

Use a dedicated offline test namespace on Apple Silicon macOS 15 with
Homebrew Python 3.14 at /opt/homebrew/bin/python3 and Pueue 4.0.5.
The installer ships manifest-verified Python sources and the explicit
file-custody initialization command. It never starts
a service or edits a daemon, queue, PATH, shell profile or existing HOME.

## Protected v0.1.1 installation

For new v0.1.1 managed submissions, use the reviewed artifact and the explicit owner steps in [protected setup](protected-setup.md). The historical flat installation example below is for v0.1.0 compatibility only; a new protected installation without verified custody holds rather than creating a raw task. No automatic update, migration, daemon setup or custody activation occurs implicitly.

## Historical flat installation (v0.1.0)

Run from the reviewed source tree, in a trusted directory. Choose a new
absolute canonical path under a private parent. Keep your ordinary HOME
while invoking the installer.

```sh
umask 077
target="$(cd "$HOME" && pwd -P)/admission-private"
python3 -B install.py install --target "$target" --confirm-offline
python3 -B install.py doctor --target "$target"
```

Save the printed generation. Doctor checks installed files and reports
the local platform and client presence. Verify interpreter and client
versions separately. The initial private client is deliberately absent.
Before any submission, provision a separate daemon with private config,
HOME, socket, PID and data paths. Supply an owner-only executable
at $target/private-client that pins the absolute client and private
--config file, checks endpoint ownership and fails closed without fallback.
See the [private client fixture](../tools/native-pueue-config.py) and
[daemon example](../tools/native-pueue-restart.py). Never point this at
an existing queue. Check status -j through that client. Configure the
empty namespace with default, heavy and opportunistic at 1 slot each,
cloud-review and unit at 4 each and build at 2. Verify the private
daemon, workers and dispatcher share the same HOME and [settings](configuration.md).
Use trusted executables and PATH. Never delete the generated config:
installed generations reject missing settings, a different HOME, an inactive generation or an unexpected client or bin path. Source checkouts retain compatibility defaults.

## Durable intake

In the private environment only, after the required owner activation for
v0.1.1, with producers stopped, enable the owner-only intake marker once. Schedule service-tick every 30 seconds
under that same private HOME. Run submit from a dedicated work directory.

```sh
export HOME="$target"
bin="$HOME/.local/bin"
(umask 077; set -C; : > "$HOME/.local/state/resource-auto-intake-enabled")
"$bin/resource-submit" unit --label smoke --request-id smoke-001 -- /usr/bin/true
python3 -B "$bin/resource_park.py" service-tick
python3 -B "$bin/resource_park.py" status
"$bin/resource-status" --json
```

The optional Codex review profile is not usable in the stock installed
generation: its exact managed Codex executable is not packaged. A separate
supported and approved configuration is required; do not add an executable
to the immutable generation or relax its checks. Protected delivery does
not enable a new profile.
Do not add executables to the managed directory. Ordinary keyed review
remains supported. The installer provisions an empty registration index
and registry exactly once. Missing or mismatched history blocks intake.
Preserve both with the entire private namespace. Never restore stale
snapshots over a newer daemon or reuse IDs after losing state.

New v0.1.3 keyed registrations are bounded by a 4 MiB serialized identity
index budget (in addition to the parked-job limit). The prospective entry,
including the maximum native ID size, is reserved before native add. Exact
existing request acknowledgements precede this capacity check. Existing
larger histories can be read or an already-accepted registration can be
explicitly reconciled only when the validated registry gives an exact,
finite bound; no history is removed, truncated or replayed. A new task
cannot be accepted at that capacity. Larger histories outside the legacy
migration reader's 4 MiB budget remain an offline migration HOLD; do not
delete evidence to make them fit.

The protected dispatcher uses two independently authenticated selection reads
within the existing eight-second tick. If too little time remains to begin
the durable phase change it reports `WAIT budget-before-phase` without
writing a dispatch intent. It verifies the exact current native row, registry,
custody and authority before release, without re-projecting the entire
history per record. A fixed stage name can accompany a tick timeout.

If a protected submission was durably registered but interrupted during
final confirmation or journal retirement, the dispatcher can retire only
that exact fully committed journal. It authenticates the original intent,
record, index, protected payload binding and fingerprint; the task must
still be the unique unscheduled stash with no release or execution
witness. A frozen manager, conflicting reconciliation, unresolved lease,
ambiguous record or changed custody remains HOLD. The preparation and retirement ticks
do not release, enqueue, repair any registry entry or add a task. A normal
tick after retirement can independently select that same native ID. Before
removing the original registration journal it fsyncs a distinct, private
retirement marker at the existing reconciliation-journal path. That tick
reports `WAIT retirement-prepared`; both files remain, and the next
tick independently authenticates the marker and original before removal.
If either
original-journal removal or its directory sync is interrupted, the marker
blocks new admission and dispatch. A later tick can resume only after
fresh authentication of the same exact still-unreleased committed record,
and durably prove the original journal absent before removing the marker.
No compensating writes run after an expired tick. If the final marker
removal sync fails, the original absence is already durable; a marker
that reappears after a crash and whose native task has since been released
requires owner review. Incomplete registration, malformed markers and
unrelated reconciliation remain owner-review cases.

Global resource status includes `pending_registration` only when a
registration journal or retirement marker is observed or unreadable. Its age in seconds may
be unknown. An exact fully authenticated committed observation can show
the native ID and `PENDING_COMMITTED_OBSERVED`; otherwise it reports
`PENDING_UNVERIFIED` with no native ID. These are observations, not
permission to replay. No request ID, alias, payload or local path is
included in this diagnostic. A failed retirement or durability check is
HOLD; never retry a submission under a new ID.

For an eligible parked task, status may show the last observed dispatcher
reason and its time, such as `GROUP_RESERVED`, `REPOSITORY_CONFLICT`,
`EXCLUSIVE_WORKLOAD`, or `DISK_RESERVE`. These are last verified decisions,
not current blockers or permission to run. A task not individually examined
can show `ADMISSION_NOT_YET_OBSERVED`; an earlier reason is never refreshed
merely by skipping it again. Evidence older than 90 seconds is
`STALE_PARKED_OBSERVATION`; malformed, unavailable or future-dated evidence
is `PARKED_OBSERVATION_UNAVAILABLE`. No blocker ID is inferred from those
reasons; the nominal 30-second recheck is not a start-time prediction.

The bounded private observation sidecar is distinct from the registration
ledger. Only completed dispatch passes with verified per-job decisions and
spare time attempt one optional atomic publication, after releasing the scheduling locks and timer. Its
independent nonblocking writer lock cannot authorize or delay another
admission pass. The optional filesystem I/O is not a hard real-time wall
clock bound; the existing eight-second scheduling budget is unchanged.
Failure to publish does not change the selected task, authorize a replay,
or refresh the earlier evidence. Status verifies the exact still-parked
identity and generation before displaying any reason; it does not repeat
admission or infer a reason from current resource usage.

A protected `dispatching` record is still a fence. Automatic recovery is
limited to one exact unscheduled, authenticated native stash with matching
registration and two independent current observations that establish no
release, invocation, entry, claim, diagnostic, lease or outcome evidence.
Only its phase changes back to `parked` (`WAIT pre-release-intent-recovered`);
that tick does not add or enqueue anything. The next ordinary tick must
select the same accepted native ID with fresh admission. Any release witness,
unknown evidence, changed authority or raw legacy dispatch intent remains
HOLD, even if the native task looks stashed. Do not manually replay it.

Use a new non-secret stable ID per logical operation. Save it before
calling. A numeric response identifies the accepted native task. After a
timeout or lost acknowledgement, [look up the request](#recovering-a-lost-task-id)
first. If a retry is independently authorized, use the identical keyed call.
No new ID, unkeyed fallback, native restart of a task or automatic replay.
A changed fingerprint, missing history or journal requires investigation.
The v0.1.2 candidate adds a fixed `INTAKE HOLD stage=...` diagnostic to
protected submission failures. It identifies the last phase only, never
proves whether an external action occurred. For example a failed
`post-bind-snapshot` or `commit-confirmation` may leave an existing native
stash and registration journal; do not submit another request or clear
the journal. Full observation and explicit same-ID recovery still apply.
An unaccepted capacity rejection creates no task. A submission exit 75
is inconclusive. A child exit 75 is terminal. Inspect native Done results,
worker receipts and [supervision evidence](supervision-recovery.md).

| Path | Behavior |
| --- | --- |
| Keyed review, unit, build, heavy, emulator, simulator | Maximum 32 parked. Build uses the conservative heavy group. No keyed profile combination. |
| Direct unkeyed and historical wrappers | Direct protected submissions have no durable caller acknowledgement; previously registered legacy raw workers may drain under existing exact identity checks only. A worker can wait in a slot. Never retry an uncertain direct add. |
| Deploy | Explicitly supervised and approved direct submission only. Keyed deploy rejected. Recheck authority and [reference bindings](cloud-run-secret-references.md) for each operation. No scheduled retry. |
| Manual stash, unmanaged and legacy tasks | Never adopt, enqueue or remove. Pause producers separately for migration. |

Parked means stashed without a slot. Dispatching is a durable single-use
enqueue intent. Lost enqueue response requires reconciliation. Dispatched
means inspect the native queue for queued, running or terminal state.
Held or unresolved evidence blocks unsafe automation. Revoke an undispatched
ID with resource_park.py revoke ID. This leaves the native stash intact.
In history-adopted mode, per-ID revocation requires verified active history
custody and exact shadow registry readback; unavailable custody is HOLD,
not a successful revocation against the preserved legacy registry. The common
freeze remains a deny-only control even when custody is locked.
Use resource_park.py freeze to stop new keyed intake and ticks. Pause
direct producers and explicit park separately.

The single controller and shared start gate select the oldest eligible
record by creation time and numeric ID. After eight younger dispatch
intents, a blocked eligible head stops further backfill. Keep history.
Clock changes, stale generations, direct traffic or persistent resource
shortages preclude a wall-time guarantee. Queued and starting parked
workers reserve dispatch until leased or terminal. Running leases fence
conflicts. No time-based ownership expiry. A tick checks terminal orphans
twice before archiving, including when a v2 lease remains but no work is
parked. An idle tick without either does not query the native queue. Freeze
and uncertain registration or reconciliation still prevent the pass. An
idle recovery pass never enqueues or adopts a task. A late pressure change after enqueue may still
make a running wrapper wait in its native slot. Pueue cannot re-stash a
running task. Never replace that attempt. See [native cancellation](native-cancellation-recovery.md).

## Controlled drain and restart

Stop every producer first. Leave ticks running under the original version
until accepted work drains, then stop the timer, freeze, verify the marker
and repeat the inventory. If already frozen with outstanding stashes, keep
all producers and timers stopped. Resolve holds before authorizing any
backlog. Never manually clear registration or recovery journals.

### Interrupted protected keyed registration

The v0.1.2 candidate adds a narrow, explicit recovery operation to the
selected protected manager (not available in the published v0.1.1 package):

```sh
resource-migration-route reconcile-registration SAME_REQUEST_ID
```

Use the original non-secret stable request ID, never a replacement ID. This
operation holds the same start gate, examines the original registration
journal and verifies exactly one already-bound native Stashed task with no
scheduled enqueue or execution evidence. The authenticated envelope,
reservation, manager witness, request alias, approval, current configuration
and native identity must all agree. It can finish only that registration's
missing record/index update, including an interrupted write of either durable
step. It never adds, enqueues, runs, signals or replays a task. It preserves
the existing payload and native ID and retires only the matching journal
after both durable records are verified. An index-only candidate (record loss),
missing native row, missing custody evidence, already released/entered work,
duplicate identity, other discrepancy or any uncertain observation stays HOLD.
No timer or automatic retry invokes this operation. Before applying it,
quiesce affected producers and the dispatcher using their reviewed controls;
verify the same generation and preserved journal. The operation itself does
not dispatch, but once it retires the journal an already-authorized dispatcher
can see the parked record and begin normal dispatch. Inspect the numeric ID
returned and the protected status, then resume only on explicit operator approval.
If the recovery response is lost after the journal has retired, use ordinary
status and the original same-ID submission contract to recover the receipt;
never create a new request. This is not a general historical repair or a way
to clear a launch/recovery fence. It requires the currently selected package
that implements this command; no fallback to an old generation.
To resume only after explicit operator authorization for all eligible work,
use the following with no concurrent actors in the private HOME. It archives
only a validated freeze marker under the start gate. Use a fresh shell
with your original HOME. Set target to the canonical installation path
and active_generation to the exact ID printed by the last successful
install, upgrade or rollback. The subshell restores the private HOME.
Use that private HOME again for subsequent canary and tick commands.

```sh
(
set -eu
: "${target:?set the absolute private installation path}"
: "${active_generation:?set the active generation ID}"
test "$target" != "$HOME"
export HOME="$target"
cd "$target/.local/bin"
python3 -I -B - "$target" "$active_generation" <<'PY'
import sys, uuid
from pathlib import Path
target = Path(sys.argv[1])
generation = sys.argv[2]
expected = target / ".local/admission-versions" / generation
if (not target.is_absolute() or target != target.resolve()
        or len(generation) != 32 or any(c not in "0123456789abcdef" for c in generation)
        or Path.cwd() != expected or (target / ".local/bin").resolve() != expected):
    raise SystemExit("wrong private generation")
sys.path.insert(0, str(expected))
import resource_park as park
import resource_runtime as rt
if (not rt.INSTALLED or rt.H != target or rt.S != target / ".local/state"
        or Path(rt.__file__).resolve().parent != expected
        or park.FREEZE != rt.S / "resource-park-dispatch-frozen"):
    raise SystemExit("wrong installation")
with rt.Gate(wait=10):
    rt.ensure_current_config()
    if park.journal_exists() or rt.exists_strict(park.REGISTRATION):
        raise SystemExit("hold for reconciliation")
    if not park.markers.present(park.FREEZE):
        raise SystemExit("expected a verified freeze")
    park.FREEZE.rename(park.FREEZE.with_suffix("." + uuid.uuid4().hex))
    park.sync_state()
PY
)
```

Keep automation off on any error. Check private endpoint identity and
status again. For v0.1.1 after an isolated daemon restart, the stale
worker-authority record must HOLD until the owner verifies the new
daemon/PID/socket, same queue identity, config and preserved history and
explicitly records that exact new authority. Never adopt another daemon. Run one supervised tick at a time for approved drain work.
After drain, refreeze before switching versions. After a switch, verify
the same namespace and empty backlog, resume as above, submit one harmless
keyed canary and verify one terminal execution. Only then restart ticks
and restore approved producers.

## Upgrade, rollback and removal of historical flat installations

For v0.1.9 use the [clean installation and offline rollback procedure](protected-setup.md). The historical commands below cannot update a protected installation.

A protected activation marker/root or related protected history fences package upgrade, rollback and uninstall. Do not remove the marker/root, restore old state or deploy an older reader to work around HOLD. Compatible protected transitions remain a separate approval/implementation gate. The commands below describe the existing raw-only drained namespace lifecycle.

Follow [drain and rollback](migration-acceptance.md) first. Stop ticks,
producers and private daemon after verified drain. Preserve the entire
namespace and evidence. Return to the original HOME in a fresh shell,
set target as above and choose the applicable command.

```sh
python3 -B install.py upgrade --target "$target" --confirm-offline
python3 -B install.py rollback --target "$target" --generation "$saved_generation" --confirm-offline
python3 -B install.py uninstall --target "$target" --confirm-offline
```

Upgrade and rollback atomically switch the command link. Recheck doctor,
config compatibility and private endpoint before restarting. Uninstall
detaches commands and retains version archives, user files, config,
logs, state and queue. Never remove a live namespace. On interruption
inspect the link and generation manifests offline before continuing.

## Trust and release checks

Trusted same-user foreground processes only. No hostile same-user,
detached-process or external side-effect protection. Avoid credentials in shell history and child-owned logs/files. With
verified protected v0.1.1 transport, supported secret-shaped arguments
are not rejected for their spelling; the existing environment allowlist
and authorization/resource checks remain. The manager protects its own
persistence; it cannot prevent access to live owner processes or child
outputs stored outside bounded encrypted capture. Serialize namespace mutation and
restart. Keep native add, enqueue, remove, edit, kill and restart outside
normal operations. Never infer ownership from an ID alone.

The v0.1.0 path extends the existing registry. The proposed SQLite request
subcommands in m1-contract.md remain a separate design. Runtime, submit,
parallel and telemetry share native status decoding. Admission owns worker
parsing and the dispatch digest. Platform probes own swap decoding.
Telemetry retains its historical observation parser. Legacy helpers still
have migration callers and remain installed. See [release gates](releasing.md).


## Queue timing in telemetry

The class report uses each retained job once (the existing retention window).
All three averages are independently paired intervals in seconds:

- `mean_queue_seconds` / `native_queue_samples`: native actual
  `enqueued_at` to wrapper `start`, as before.
- `mean_created_to_enqueue_seconds` / `created_to_enqueue_samples`: native
  `created_at` to actual `enqueued_at`, including time spent parked. This
  is creation-to-enqueue, not a measurement of only the parked phase.
- `mean_created_to_wrapper_start_seconds` /
  `created_to_wrapper_start_samples`: native `created_at` to wrapper
  `start`, not payload start.

Counts are jobs with two valid, ordered timestamps for that particular
interval, not host samples. They can differ for partly observed jobs.
An unavailable or invalid interval is excluded; when no valid job has
that interval, the mean is `null` and the count is zero. A measured zero
is included. A scheduled stash timestamp, observation time or payload
measurement does not substitute for an actual native boundary.

## Observing a v2 payload result independently of cleanup (#40)

`resource-status --task <native-task-id>` (or with `--json`) reports an
explicit read-only `payload_observation`. The ordinary active-job list, native
Pueue status, wrapper exit codes and admission/replay contract are unchanged.
`EXIT_OBSERVED` is the signed direct child exit status recorded immediately
on reap; 0 means the payload reported success, not that its side effects
were independently verified. Negative values represent signal termination.
`UNKNOWN` means no valid matching evidence (including old versions,
pre-launch deferral, an unreaped child, unavailable/corrupt evidence or
interrupted publication); do not infer success from a native queue result.


Through the protected migration facade, `observe protected status|log|wait <id>`
returns the same fixed successful summary. A failed observation returns 75
with a fixed reason: `ROUTE_UNAVAILABLE` (selector/authority or invocation),
`OBSERVER_TIMEOUT` (capture or 25-second wait budget),
`OBSERVER_UNAVAILABLE` (selected observer failed), or `INVALID_RECEIPT`
(malformed/nonmatching success response). No raw child output or error is
printed. These failures describe the read, not the task; observe the original
task ID again rather than replaying it. Each capture remains at most 10 seconds.
Explicit protected task reads use a short, shared lock on the existing
start-gate inode and one verified snapshot; they never create a lock or
grant admission authority. Ordinary global status is unchanged.

### Recovering a lost task ID

If the numeric ID was lost after a keyed submission, use its original
non-secret request ID in the **same installation**. You do not need the
original command or working directory. Request IDs are local to an instance.

For a standalone installation, set `private_target` to the canonical absolute
path of the original private HOME. Run the installed observer as the owner.

```sh
HOME="$private_target" "$private_target/.local/bin/resource-status" --json --request-id smoke-001
```

For a host with a configured migration facade, use the owner login shell
with the normal login HOME. This command reads only the currently selected
protected deployment. Confirm it still selects the original instance first.

```sh
"$HOME/.local/bin/resource-migration-route" observe protected request smoke-001
```

* `MATCH` includes the native task ID and protected status fields under
  `payload_observation` (standalone) or `receipt` (facade). Check the payload
  exit and cleanup fence separately.
* `ARCHIVED` means the request is retained in history. No live task ID is returned.
* `NOT_FOUND` means no match in this verified snapshot of this deployment.
* Exit 75 means the observation is uncertain. Pending registration, conflicting
  evidence, unavailable keys or expiry of the four-second read budget can
  cause this. Repeat the read after the condition clears.

No lookup result authorizes a retry. The lookup cannot submit, repair or
release work. It does not support unkeyed deploys or the legacy queue.

Protected history intake checks remaining time before writing the first
registration intent or direct reservation. If 12 seconds or less remain
in the 20-second producer budget, `INTAKE HOLD stage=precommit-budget`
means this attempt did not start a new registration. An existing keyed
receipt can still be returned. A later timeout can leave partial state.
Preserve it and inspect the original request before taking recovery action.

### Observing multiple task IDs

For 1 to 10 already accepted protected native task IDs, use a single explicit
batch query in the protected epoch instead of repeating status calls. Run
this from the owner login shell (not with the private manager HOME):

```sh
"$HOME/.local/bin/resource-migration-route" observe protected status-batch 7 12 8
```

Replace the example IDs with IDs from the protected submission records.
Duplicates, noncanonical numeric IDs and larger lists are rejected; receipts
are returned in the exact input order. This is a status query, not a batch
wait or polling service. The JSON object contains `schema_version`,
`observed_at` (UTC, verified queue-read completion time), `consistency` and
`receipts`. Each receipt has the same fixed eight fields as an individual
protected observation. An unknown/missing/mismatched or raw legacy task has
`native_state`, `wrapper_result`, `wrapper_code` and `payload_exit_code`
`null`, with payload and cleanup `UNKNOWN`. A failure verifying the common
snapshot fails the entire read (75); a valid snapshot can contain individually
unknown or partial evidence. No unrequested task list or raw output is emitted.

The private manager's equivalent JSON-only command is `resource-status
--json --tasks 7 12 8`; it emits `payload_observations` in its existing
un-normalized six-field per-task format. The manager authenticates one fresh queue
snapshot within the existing four-second shared-read budget and releases the
shared gate before per-task receipt/fence reads. The per-task records may
change while being read; this is not an atomic status transaction. The
facade uses one capture, still bounded by 10 seconds and the existing
25-second outer observation bound. Successful observation (exit 0) does
not establish any task's success; apply the individual receipt conditions
below to each expected ID. Never resubmit merely because an observation is
unknown, incomplete or failed.

### Counting observed success in automation

The facade's `wait` exit 0 acknowledges the observation, not task success.
Set `PROTECTED_TASK_ID` to the native ID from the already accepted protected
submission record (not a guessed ID, a legacy epoch ID, or an ID read back
from the observation itself). A caller can use the following as a single
success check. The example's exit 0 is PASS; exit 1 is HOLD, meaning success
was not established. HOLD is not permission to resubmit or to clear a fence.
The 30-second observation timeout is a caller-side bound, not a job timeout.
The example selects the installed facade from the owner login home, not
from an overridden `HOME` (such as the protected manager home).

<!-- protected-wait-success-example -->
```sh
/opt/homebrew/bin/python3 - "${PROTECTED_TASK_ID-}" <<'PY'
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

def hold():
    print("HOLD: protected success not verified; do not resubmit", file=sys.stderr)
    raise SystemExit(1)

def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result

def reject_constant(value):
    raise ValueError("non-JSON number")

if len(sys.argv) != 2 or re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", sys.argv[1], re.ASCII) is None:
    hold()
task_id = sys.argv[1]
try:
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        hold()
    login = Path(pwd.getpwuid(uid).pw_dir)
    if not login.is_absolute() or login == Path("/") or login.resolve(strict=True) != login:
        hold()
    info = login.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
        hold()
    route = login / ".local" / "bin" / "resource-migration-route"
    observed = subprocess.run(
        [str(route), "observe", "protected", "wait", task_id],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=30, check=False,
    )
    if observed.returncode != 0 or type(observed.stdout) is not bytes or len(observed.stdout) > 4096:
        hold()
    receipt = json.loads(observed.stdout.decode("utf-8"),
                         object_pairs_hook=unique_object, parse_constant=reject_constant)
    expected = {
        "epoch": "protected", "task_id": task_id, "native_state": "Done",
        "wrapper_result": "Success", "wrapper_code": None,
        "payload_state": "EXIT_OBSERVED", "payload_exit_code": 0,
        "cleanup_fence": "NO_FENCE_OBSERVED",
    }
    if type(receipt) is not dict or receipt != expected or type(receipt["payload_exit_code"]) is not int:
        hold()
except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError, RecursionError):
    hold()
print("PASS: protected success observed")
raise SystemExit(0)
PY
```
<!-- end-protected-wait-success-example -->

Even PASS is an observation of those conditions, not independent verification
of the payload's external side effects. On HOLD retain the original epoch
and task ID for any later separately chosen observation. Do not submit again
solely because the read failed or cleanup remains uncertain.

A payload can report 0 while the wrapper/Pueue task indicates failure (75)
and its cleanup fence is still present. Do not rerun it on that basis.
`FENCE_OBSERVED`, `NO_FENCE_OBSERVED` and `UNKNOWN` describe only the
current read-only token-specific fence observation, not proof of process
absence or authorization to start work. An archive/reconciliation never
rewrites the payload exit. Existing recovery still requires its independent
terminal/native identity, repeated process observations, lease integrity,
locks and journal checks. Operators must not remove an uncertain fence or
replay a started or ambiguous operation.

New v2 attempts record private launch and exit evidence under
`resource-outcomes`; the native task ID, creation time, enqueue/start timestamps, token and waiting
receipt must match (including after an in-place restart). The launch and exit records are immutable, with a durable pending
marker around exit publication. Evidence contains no payload command,
working path, environment, label or credentials. A storage failure
retains the existing supervision fence; it is not a reason to replay. Storage
checks assume cooperative same-owner processes; they are not isolation from
a malicious process running as that owner or replacing ancestor directories.
Older receipts and legacy heavy-run/review-run/parallel paths have no new
payload evidence and keep their existing behavior. Outcome history uses the
existing isolated state boundary; migration/rollback must retain it
untouched (retention design is a separate issue). Do not manually copy a
result between native task identities or generations. This is an isolated acceptance step for #40,
not a deployed fix or a diagnosis of the real TestFlight cleanup incident.

## Durable unit receipts

This opt-in prototype requires a fresh v0.1.9 private installation with
`--enable-dispatch` and a working dispatcher. Use the default numeric route
if a caller expects a task ID or the installation must serve concurrent
producers. Verify the timer before opting in. An acceptance just after a
periodic tick can wait the full interval before registration.

Standalone example from a dedicated working directory using a new stable
non-secret key for one request:

```sh
bin="$private_target/.local/bin"
HOME="$private_target" "$bin/resource-submit" unit --request-id example-001 --ack durable-v1 --label smoke -- /usr/bin/true
HOME="$private_target" "$bin/resource-status" --json --durable-request example-001
```

For a selected host use the same submission options through the existing
facade. Observe the original deployment with
`resource-migration-route observe protected durable-request example-001`.
Do not use both examples to submit the same work.

* A new submission returns `{"schema":1,"state":"PENDING"}` after durable
  publication. A verified existing active registration returns MATCH
  with a string `task_id`. Neither establishes execution success.
* The versioned observer returns `schema` 1 and `lookup` PENDING, MATCH,
  ARCHIVED, CANCELLED or NOT_FOUND. MATCH includes `payload_observation`
  on the standalone path and `receipt` on the selected host. Check the
  wrapper, actual exit code and cleanup separately. Old observers hold
  on pending or cancelled keys. A timeout or exit 75 requires inspection.
  Never replay based on a miss, a lost response or an uncertain attempt.
* At most four durable unit requests may wait. Pending requests and
  cancelled keys together are capped at 128. Parked work and history
  capacity can reduce available space. Pending work holds new numeric
  registrations (including deploy) and retirement. Existing receipts
  remain readable when their evidence is consistent.
* Keep each working directory available. A tick selects one attempted
  request first, otherwise the earliest eligible claim. It can skip a
  missing directory before an attempt and report `pending-cwd` when
  none are eligible. Shared uncertainty can still block the whole queue.
* With pending work, one service invocation can include a registration
  pass (20-second producer budget) followed by a separate dispatch pass
  (eight-second budget). Allow for both plus lock waits and startup.
  Registration alone cannot release a worker.
* To withdraw a proven unattempted request, use
  `HOME="$private_target" python3 -B "$bin/resource_park.py" cancel-acceptance example-001`
  or the selected `resource-migration-route cancel-acceptance example-001`.
  Verify CANCELLED. The key remains retired. After 128 cancellations this
  installation refuses new deferred requests. Numeric submissions with
  other keys remain available. Never reset the file.
* An interruption before the attempt grant can leave a matching preparation
  journal. The next tick can retire just that unattempted intent. A fully
  committed binding can be rediscovered without issuing another add.
  When the attempt is uncertain, freeze intake, retain the original encrypted
  file, keys, journal and queue, and use the existing registration recovery
  procedure only with exact matching evidence. Missing or conflicting
  evidence requires operator investigation and can block the installation
  indefinitely. Do not delete files or change IDs to bypass a hold.

The file `.local/state/resource-intake-v2.bin` is required even when empty.
It contains authenticated encrypted data. Preserve it with its own private
installation. No protection against coordinated same-owner rollback is claimed.

Use `HOME="$private_target" /opt/homebrew/bin/python3 -B "$bin/resource_park.py" pending-status`
for aggregate counts. A zero count alone cannot authorize rollback.
Only on standalone installations, the same command with `wake-plist` emits a private LaunchAgent declaration
containing local paths. Review it locally before any owner activation.
It does not load a service. The generated wake-tick refuses host selection. Keep selected hosts on their migration route. Use one dispatcher per installation. File
changes are advisory and may coalesce. The declaration runs on load,
throttles starts to three seconds and requests a 30-second fallback tick.
Verify catch-up after sleep and disable the agent before switching installations.

### Pending storage and holds

A producer owns the start gate while publishing an encrypted claim. The
dispatcher and cancellation path take the controller lock before the
start gate. Each claim itself represents a capacity reservation. Claim
order comes from the encrypted list. Its wall clock timestamp is only
for diagnosis. A private temporary ciphertext is synced, renamed and
the parent directory synced before acknowledgement. No storage transaction
spans a native add. Only one attempted claim may own a handoff. After a
verified binding the native record accounts for that claim. New admissions
cannot race this transition. A fixed disk cleanup cannot spend a reserved
native slot. Check available disk space externally if cleanup is blocked.

Use the phase, age in seconds, reason, scope and next check in
`pending-status` as advisory data. The selected attempt and oldest claim have separate ages. Age is unavailable on a backwards
clock or with no pending claim. For VERIFY_ATTEMPT inspect the original
receipt and journals without adding work. For PENDING or BACKLOG_FULL
check dispatcher health and the working directories. IDENTITY_LIMIT
counts pending and permanently cancelled aliases together. There is no
automatic compaction or alias reuse. Draining pending claims can free
space, but 128 cancellations permanently disable new durable claims for
that installation. Keep the old installation intact and use an independent
clean installation for a new identity namespace after safe drainage.
EMPTY still requires queue, lease and journal inspection.

### Recovery and contention in v0.1.9

For a selected host run `resource-migration-route observe protected recovery-status`.
On a standalone installation run
`HOME="$private_target" /opt/homebrew/bin/python3 -B "$bin/resource_park.py" recovery-status`.
The aggregate is advisory. The age refers to registration creation.
An empty pending list alone cannot rule out a release in progress.

- For `REGISTRY_UNVERIFIED`, preserve the registry, index and journals. Inspect the matching registration before attempting any documented reconciliation.
- For `COMPOUND_HOLD`, stop producers, preserve both owners and compare the registration journal with the exact binding and native row. Resolve only a proven registration via the existing procedure before inspecting the dispatch owner. Hold on conflicting evidence.
- For `DISPATCH_UNCERTAIN`, check the release witness, task identity and exit receipt. A lost enqueue reply may mean a child already started. Never enqueue again. Automatic rollback to parked requires independent proof that release did not occur.
- `BYPASS_LIMIT` means the older blocked job already has eight younger dispatches. Later jobs wait for the head to progress even when their own resources might suffice.

Activation and submission gate acquisition share a 30-second deadline including
preparation. After acquisition, the intake budget is 20 seconds with 12 seconds
reserved before commit. An external 30-second observation can expire during
publication. Treat missing output as unknown. Inspect the original key before
any further action. Gate diagnostics distinguish activation, preparation
expiry and submission contention. None authorizes a resend.
