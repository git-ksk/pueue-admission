# Protected fixed disk-recovery lane (migration prerequisite)

The protected package can include a fixed `disk-maintenance` executable.
It is unavailable unless the owner has supplied a separately reviewed
local maintenance policy in the **selected private manager state**, at
`resource-maintenance-v1/policy.py` (0600, single link) and
`resource-maintenance-v1/policy.json` (0600, single link) inside an
owner-only 0700 directory. This is not an automatic activation, new
cleanup policy, or authorization to edit live files. No project-specific
cache allowlist or local runtime credentials are distributed in the package.

The marker must contain exactly schema=1, deployment, queue_config,
manager_config (matching the activated protected endpoint), and the
SHA256 of the reviewed policy.py bytes. Missing, changed, unsafe or
unexpected metadata is HOLD. The owner supplies trusted Python code, not
a sandbox. The policy must declare MAINTENANCE_API=1 and expose:

- `poll(force, view, submit)`: the existing capacity/eligibility checks,
  cadence, alerting and duplicate detection; call submit() at most once
  when the existing approved capacity recovery rules require it.
- `plan(view)`: existing non-destructive plan.
- `clean(task_id, view)`: existing allowlist, time-to-live, approval
  marker, PIN/KEEP, inode and cooperative lock checks, pending-cleanup
  journal, bounded deletion count and resource/simulator checks. Call
  view() at every existing exclusive/identity recheck, preserving the
  existing deletion boundaries. No new delete scope is implied.
- `reconciled(task_id, view)`: return True only after verifying completion
  or a safe deferral with no unresolved cleanup journal. The policy must
  execute synchronously, never detach or retain child processes.

The wrapper holds the manager's heavy and extra slot locks for the entire
clean operation; the local adapted policy must not reacquire them or use the
legacy default Pueue daemon. The wrapper takes the manager gate for
reservation, worker claim and terminal receipt, and view() verifies current
exclusive ownership. Before invoking policy cleanup the wrapper durably
publishes a maintenance-specific emergency fence recognized by ordinary
admission. It clears only its exact fence after the pinned policy reports
reconciled cleanup, the same native attempt is still owned, and the
worker has no living child descendants. Ambiguity leaves the fence in
place; no automatic cleanup or replay is authorized. Policy stdout and
stderr are suppressed (including child descriptors); only fixed wrapper
status/receipts are emitted. Owner-managed policy logs are outside that
output boundary. The selected manager HOME, queue and state are used.
The owner-approved cache roots and eligibility rules are not changed by
using private manager HOME. No login credentials are copied.

Only the fixed heavy-group worker command with a generated token is
registered; the wrapper never accepts caller-supplied command, group,
directory or environment. There is no general resource-floor option.
The lane can recover capacity below the ordinary minimum; submission
requires less than 25 GiB, a known idle queue (no queued, running or
paused work) and no unresolved leases or emergency. It intentionally
waits for active work to drain rather than risking a legacy queued-job
admission deadlock. Raw add is stashed and acknowledged under the
selected gate; non-terminal, partial or uncertain registration/result
evidence holds. A native restart is not a new cleanup authorization.
An observed terminal receipt is archived before the next independent
capacity poll may register new work. Never remove uncertainty records
or replay a raw add to get past a hold.

The legacy maintenance timer and script remain untouched by installation.
A future coordinated migration must review the exact local policy copy,
confirm a single active manager, explicitly disable old producers and
schedule the selected fixed maintenance entry point through the shared host
route (`resource-migration-route maintenance poll`), never a raw Pueue add.
The native worker entry is not a public route. No real cache
deletion is authorized by the isolated test or these instructions.
