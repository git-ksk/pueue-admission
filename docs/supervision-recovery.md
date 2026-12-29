# Supervisor failure and orphan evidence

The runtime is cooperative. It does not isolate every possible descendant at
the OS level and never promises exactly-once side effects. A terminal Pueue
state, exit 75, an absent PID, or an absent receipt alone never permits replay.
This guide covers the repository code, not permission to modify or roll out an
installed daemon.

## Read-only inspection

In the configured environment you own, identify the exact managed request
from the admission/lease record. To observe an orphan without changing its
queue, processes or state files:

    python3 -B resource_recovery.py --inspect <lease-token>

The token is the 32-character lowercase hex suffix of a v2 lease. The report
contains reason codes and observed process IDs, not argv, credentials or a
command to run. It is a single non-atomic observation with bounded file, process and queue reads. In particular
`needs_two_locked_samples` does not authorize a launch or recovery; state may
change between observations.

- `residual_process_evidence`: use the affected workload's regular shutdown
  or wait for it to exit. An observed detached PID with matching birth still
  does not authorize a signal to a numeric PID or PGID, even within the
  original group. The current process sampling and POSIX signal APIs cannot
  atomically tie observed birth to delivery. Only an actual unreaped direct
  Popen child is automatically signalled, either by the supervisor or by the
  explicit owned-helper guardian below. All other observed survivors stay
  fenced. Never signal a process solely from this report.
- `owned_helper_confirmation_pending`: the attempt's immutable helper
  intent, start or terminal proof is absent, unsafe or conflicting. Do not
  use process absence alone to clear the fence; inspect the exact attempt.
- `native_identity_unconfirmed`, `native_task_not_confirmed_terminal`,
  `launch_identity_uncertain`, or `evidence_unavailable`: keep the fence.
  Match the native task ID, exact creation time, launch receipt and lease to
  authoritative records. Status must be one known terminal variant for that
  already-launched task, with valid native timestamps and exactly one native
  row carrying its launch token. A stalled or missing sample is not proof of
  absence.
  Do not re-enqueue a terminal attempt or change an unrelated or manual task.
- `emergency_or_recovery_journal_present`: keep the journal, source lease
  if present, original-byte archive if present, and audit together. The
  source name can already be absent after rename. Check whether the archive
  and both agreeing native/process observations exist and match the same
  attempt. Do not remove the fence to make a warning disappear. If exact
  identity, persistence, or ownership cannot be established, keep the hold
  and escalate for maintenance before enabling new starts.

After a normal helper shutdown, the existing audit/start recovery path can
archive only the exact terminal lease after matching it twice under the
global gate and nonblocking slot lock. Both samples record enqueue time,
start time and the lease launch ID. An in-place restart can preserve task
ID, creation time and command. For leases with a launch ID, each sample
must also match the launch and waiting receipts, including the native
attempt times and supervisor identity. Missing or conflicting evidence
keeps the lease held. A supervisor can die before publishing an exit
record, so absence of an exit alone does not prevent recovery. A pending
publication still requires reconciliation.

Older leases without a launch ID retain the earlier identity checks only
when no modern outcome files or attempt timestamps in a waiting receipt
are present. They cannot provide the same assurance about an earlier
in-place restart. Never strip a field or remove a receipt to clear a hold.

Each sample has its own bounded reads;
the recovery pass can inspect multiple leases. Recovery itself does not signal or
enqueue. The dispatcher's budgeted tick runs this same pass when a v2 lease
remains even if no work is parked. The registry reconcile/enqueue path is
skipped on that idle tick. Freeze and uncertain registration or registry
reconciliation still stop it. A failure after the recovery journal is created leaves the journal
for manual reconciliation; it is never implicitly cleared by another scan.
If archive and audit have been made durable and final journal removal has
uncertain persistence, a later reboot may restore the hold conservatively.

## Explicit owned helper

For a fresh protected v2 installation, explicitly place the installed absolute
marker before the helper and payload commands:

    resource-submit build --label example --request-id example-unique -- \
      "$HOME/.local/bin/resource-owned-helper" --helper \
      /absolute/path/to/foreground-helper arg -- /absolute/path/to/payload arg

This syntax opts into a separate, directly owned helper alongside the actual
payload; it is not a shell expression. The first `--` after `--helper`
delimits the helper (a literal `--` argument inside the helper command is
not supported). Both commands must be nonempty. The complete submitted
argument list retains its existing protected envelope and request identity;
the explicitly selected effective payload and helper each receive their
unchanged argument list and execution environment. The standalone marker,
raw/legacy and unsupported parallel/readonly paths cannot activate the
sidecar. Omission leaves the usual supervision unchanged.

The guardian is a separate supervised session. Before either helper or main
payload starts, the protected supervisor commits a private intent bound to
the existing launch ID and exact native attempt. A unique anonymous pipe has
one writer held by the supervisor; the guardian receives only its read end.
The helper's arguments and environment travel in that pipe, not in native
queue history, guardian argv, status, receipts or logs. The actual helper
does not receive the read end; neither actual command receives the writer.
Helper stdout/stderr are deliberately discarded (not raw native logs or
diagnostic exports). The normal payload retains existing encrypted diagnostic
handling. The guardian directly owns its helper's Popen child, publishes
start identity durably, and acknowledges completed persistence over a separate
private one-byte readiness pipe. This confirms direct-child process identity,
not application-level initialization. The first helper spawn is already a
launch boundary: failures before main start retain the fence and never replay.
Before enabling the helper and again after its readiness acknowledgement, the
supervisor performs a read-only check of the original native attempt and
already-consumed claim. The guardian takes the existing short launch-serial
lock only for direct helper spawn with current configuration, lease/health,
parent identity and control EOF checked. It never owns the start gate or slot.
The supervisor rechecks admission and that the guardian and helper are still
live immediately before direct main spawn; early exit is HOLD. Slow native
observation and readiness never extend the launch-serial lock.
The guardian then observes natural exit or pipe EOF. For EOF or its own interrupt it requests TERM,
waits at most two seconds, then KILL and waits at most two seconds for
that same unreaped direct child. No sampled PID/PGID is used for signalling.

The main payload's direct-child exit observation is written before closing
the pipe; helper exit cannot overwrite it. Guardian uncertainty,
missing/conflicting intent/start/terminal receipt, failed publication or
remaining processes retain the existing safety fences. A supervisor that
dies before successful reap may leave no payload result and never permits
automatic replay. Recovery additionally checks the helper proof bound to
the native attempt and verifies actual absence of its guardian, helper and
known descendants/groups in both locked samples before archival. A receipt
or EOF alone does not establish termination.

This is explicitly opt-in, cooperative direct-child ownership. It is not
an adopter of arbitrary existing orphans, a guarantee for unobserved or
uncontrolled grandchildren, or authorization to terminate a detached
third-party logger seen only in a process snapshot. Such cases remain HOLD.
The historical upload/logger is not replayed or modified.

## Opt-in cooperative detached worker (protocol 2)

Use the existing absolute marker with `--cooperative-helper` instead of
`--helper` only for a launcher and worker implementing this explicit contract.
The selected launcher is the guardian's direct child; it starts exactly one
worker in its own session and remains its parent until that worker has stopped.
This is not an adapter for existing detached processes or tools without a
cooperative lifecycle.

The guardian supplies three helper-only environment entries:
`RESOURCE_COOPERATIVE_STOP_FD` (read-only shutdown pipe),
`RESOURCE_COOPERATIVE_READY_FD` (write-only ready pipe) and
`RESOURCE_COOPERATIVE_ACK_FD` (read-only acknowledgement pipe).
A reserved name already in the submitted environment causes HOLD rather than
being silently overwritten. The normal payload receives the original argv and
environment unchanged; the helper's arguments remain unchanged. The guardian
retains the only writer of the shutdown pipe and closes all other copies of the
worker endpoints after the launcher spawn.

The cooperating launcher passes only these endpoints to exactly one worker and
closes its own copies; the worker must not fork or pass them further. The worker
writes its PID as an unsigned four-byte big-endian integer, then closes the ready
descriptor. An open writer or additional bytes within the bounded readiness
deadline is HOLD. Protocol 2 has four bounded startup phases on the same
monotonic clock: control packet transfer, guardian preflight and direct
launcher birth, the worker's exact four-byte report and EOF, and identity
validation plus durable start/arm proof and supervisor readback. Each phase
has five seconds, with a hard 20-second total from the start of control
transfer. The supervisor waits for the preflight marker up to the shared
10-second transfer-plus-preflight bound because packet sending and decoding
can finish at different times. The guardian still has only five seconds
from verified transfer, capped by that same bound. Neither preflight nor
persistence consumes the worker's five seconds. The authorization check
before starting the guardian is separate.
The private guardian acknowledgements for the intermediate phases do not
authorize the payload. A deadline reached before **or during** an operation
prevents launch even if its result becomes available later; slow storage is
not interrupted or treated as absent. The reported timeout phase is a fixed
reason, not an exception message or helper output. Protocol 1 is unchanged.

Before proceeding the worker waits for either acknowledgement `A` or
shutdown EOF; it exits safely if shutdown/acknowledgement fails. No operational
work is authorized by readiness alone. The guardian verifies the launcher is
still its own direct unreaped child, verifies the reported worker's current
birth, direct parent and unique process group, and checks the initial scope has
no additional descendants. Only then does it durably publish the attempt-bound
start identity, send acknowledgement, publish the matching armed record and
acknowledge supervisor readiness. A missing or conflicting proof, or unrecognised
scope, never enables the main launch.

On supervisor exit or cancellation the guardian closes its unique shutdown
writer. The worker stops voluntarily on EOF; the launcher reaps its own worker
and exits. Guardian death also closes that writer in the kernel. If necessary,
the surviving guardian may use the existing bounded direct-launcher Popen
termination policy; it never signals the worker by PID/group. Actual observed
absence of the worker, its process group and all retained scope evidence is
required, including two fresh supervisor observations before normal fence release. The guardian
terminal receipt describes only the direct launcher wait result, not worker
termination. A nonzero launcher result fences normal completion.
Unexpected descendants, reused live IDs, missing arm proof, noncooperation or
uncertainty retain HOLD. A launcher/worker that does not honour this predeclared
contract cannot be made safe by supplying the flag.

Protocol-1 start/terminal evidence remains unchanged. With protocol 2, an
interrupted guardian may leave no terminal proof. Recovery may then record
`cooperative_eof_absence` only with the complete matching durable start/arm
records, actual guardian, launcher, worker and all recorded ancestry/group
absence in both existing locked samples, and the ordinary native-attempt and
lease gates. This is process absence under the agreed EOF contract, not a
nonchild exit-code or reap claim. Conflicting terminal records do not fall
back to absence-only evidence. The old reader rejects protocol 2; a compatible
upgrade requires the existing idle/fence checks, not migration of a live
cooperative session.

None of these mechanisms adds termination authority for arbitrary third-party
detached loggers. In particular, an uploader with no cooperative hook is
unchanged. A supported alternative upload path requires separate application
integration and actual authorized acceptance; do not infer an Apple upload fix
from synthetic cooperative proof.

## Locking and failure boundaries

Native attempt verification and diagnostic preparation run under the
start gate, outside the launch lock. A stopping supervisor can withdraw
health and reap its own child while that observation is in progress.
Before reaping during shutdown, the supervisor persists a separate
cleanup journal. While the gate is busy the old lease can still say
running. The journal blocks recovery even if the supervisor dies after
discovering a detached helper and before publishing its identity.
Only the creating supervisor removes the journal, after synchronizing
the updated lease and directory. An interrupted journal requires manual
reconciliation. The final check under the launch
lock verifies configuration, lease membership and health before spawn.
Lease removal still requires the gate.

The supervisor acquires health under the slot/start context, durably records
the starting lease before launch serialization and `Popen`, then releases
the start gate for the workload lifetime. Shutdown/failure releases health
before a potentially failing persistence path; its bounded direct-child
cleanup does not need the start gate. Emergency fences remain distinct from
lease cleanup. No new cancellation polling takes the start gate, and this is
not a live-wiring or acceptance claim for the experimental M1 scheduler.

Recovery records an owner-only recovery journal and fsyncs its directory
before moving the original lease. The audit and then the archive must be
durable before normal removal of that journal. Both the usual admission
check and final launch check honor its emergency filename even if the
original lease path is no longer present. Recovery does not create a new
journal when a matching emergency/recovery journal already exists.

## Isolated evidence

The regression suite kills its own supervisor subprocess after a real child
spawn but before the running lease is written. Health releases and the durable
starting fence blocks another launch even after cooperative payload exit.
The suite also covers normal gate contention, PID/birth reuse, mixed process
evidence, a launch barrier fsync failure, and real owned direct-child cleanup
when process observation and emergency writes both fail. The
private Pueue scenario demonstrates a detached fixture stays live and its
terminal lease stays fenced until it exits through its own cooperative
shutdown. No signal is sent to that detached PID. A later matching recovery
archives only the original job even with no parked registrations; other
manual stashes are unchanged.

A separate subprocess fixture demonstrates a narrow capability pattern:
a helper in its own session can exit on EOF of a unique pipe whose only
writer is owned by its supervisor. Normal writer close and supervisor death
are both tested; a separate helper is left running until its own channel
closes. That fixture does not grant authority to stop arbitrary grandchildren or
prove that a shutdown acknowledgement means the process is gone. The explicit
guardian's separate native fixture exercises the actual protected entry point
without adopting existing orphans. Neither establishes that the historical
detached logger could be stopped.

Tests inject failed audit, rename and file/directory persistence around
archive publication. Those tests emulate I/O failures; they neither prove
survival of a host power-off nor certify dishonest storage or a daemon
restart after incomplete storage writes. No automatic force-cleanup of
unobserved or detached processes, no live default daemon interruption, and
no production migration are part of this verification.
