# v0.1.0 operator guide

Use a dedicated offline test namespace on Apple Silicon macOS 15 with
Homebrew Python 3.14 at /opt/homebrew/bin/python3 and Pueue 4.0.5.
The installer ships Python sources only. It never starts a service or
edits a daemon, queue, PATH, shell profile or existing HOME.

## Offline installation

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

In the private environment only, with producers stopped, enable the
owner-only intake marker once. Schedule service-tick every 30 seconds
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

The optional Codex review profile is unsupported in installed generations.
Do not add executables to the managed directory. Ordinary keyed review
remains supported. The installer provisions an empty registration index
and registry exactly once. Missing or mismatched history blocks intake.
Preserve both with the entire private namespace. Never restore stale
snapshots over a newer daemon or reuse IDs after losing state.

Use a new non-secret stable ID per logical operation. Save it before
calling. A numeric response identifies the accepted native task. Retry
only an identical keyed call after timeout or lost acknowledgement.
No new ID, unkeyed fallback, native restart of a task or automatic replay.
A changed fingerprint, missing history or journal requires investigation.
An unaccepted capacity rejection creates no task. A submission exit 75
is inconclusive. A child exit 75 is terminal. Inspect native Done results,
worker receipts and [supervision evidence](supervision-recovery.md).

| Path | Behavior |
| --- | --- |
| Keyed review, unit, build, heavy, emulator, simulator | Maximum 32 parked. Build uses the conservative heavy group. No keyed profile combination. |
| Direct unkeyed and historical wrappers | Compatibility only. No durable acknowledgement. A worker can wait in a slot. Never retry an uncertain direct add. |
| Deploy | Explicitly supervised and approved direct submission only. Keyed deploy rejected. Recheck authority and [reference bindings](cloud-run-secret-references.md) for each operation. No scheduled retry. |
| Manual stash, unmanaged and legacy tasks | Never adopt, enqueue or remove. Pause producers separately for migration. |

Parked means stashed without a slot. Dispatching is a durable single-use
enqueue intent. Lost enqueue response requires reconciliation. Dispatched
means inspect the native queue for queued, running or terminal state.
Held or unresolved evidence blocks unsafe automation. Revoke an undispatched
ID with resource_park.py revoke ID. This leaves the native stash intact.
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
backlog. Never clear registration or recovery journals.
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
status again. Run one supervised tick at a time for approved drain work.
After drain, refreeze before switching versions. After a switch, verify
the same namespace and empty backlog, resume as above, submit one harmless
keyed canary and verify one terminal execution. Only then restart ticks
and restore approved producers.

## Upgrade, rollback and removal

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
detached-process or external side-effect protection. Avoid credentials in
argv, labels, environments and logs. Serialize namespace mutation and
restart. Keep native add, enqueue, remove, edit, kill and restart outside
normal operations. Never infer ownership from an ID alone.

The v0.1.0 path extends the existing registry. The proposed SQLite request
subcommands in m1-contract.md remain a separate design. Runtime, submit,
parallel and telemetry share native status decoding. Admission owns worker
parsing and the dispatch digest. Platform probes own swap decoding.
Telemetry retains its historical observation parser. Legacy helpers still
have migration callers and remain installed. See [release gates](releasing.md).
