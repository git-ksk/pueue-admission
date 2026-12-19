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
absence selects compatibility defaults.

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
| Direct unkeyed, profile review and historical wrappers | Compatibility only. No durable acknowledgement. A worker can wait in a slot. Never retry an uncertain direct add. |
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
twice before archiving. A late pressure change after enqueue may still
make a running wrapper wait in its native slot. Pueue cannot re-stash a
running task. Never replace that attempt. See [native cancellation](native-cancellation-recovery.md).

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
