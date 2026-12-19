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

This adds evidence across the ledger/native boundary to the separate
wire-loss probe in the [M1 contract](m1-contract.md). It simulates a lost
acknowledgement **at the controller boundary**, not transport loss, a
mid-commit process kill, or sudden host failure. The subprocess only
implements fixture reconciliation, with an in-process test orchestrator
and no alternate submit path; this does not wire M1 into the production
dispatcher, reuse the active daemon, implement timed polling, or prove
snapshot/mutation atomicity against other writers. It does not yet cover
cancellation races, uncertain enqueue with unresolved reservation, launch
boundaries, process ownership, or lease cleanup. Keep #7 and the rollout
gates open.
