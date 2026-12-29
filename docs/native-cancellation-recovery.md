# Native cancellation and orphan lease reconciliation (partial #7)

`tools/native-pueue-cancel-recovery.py` uses the same pinned Pueue 4.0.5
client and daemon and private HOME/config/socket guard as the
[native restart check](native-pueue-testing.md). It never calls the
default daemon or modifies the installed environment. With approved
binaries and within the host's resource policy:

```sh
python3 -B tools/native-pueue-cancel-recovery.py \
  --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued
```

A fixture-only launcher supplies the managed argv shape to Pueue and
executes the existing supervisor in the isolated worker. The test process
binds only the recovery module's queue observation to the guarded native
client. The supervisor writes the actual durable lease; the recovery
path uses real native terminal metadata, `ps` observations, file locks
and the existing archival code. It verifies that:

- A live supervised workload is not reconciled.
- Pueue cancels just the fixture ID and the resulting orphan lease is
  preserved. Once the original lease is recoverable and its slot lock
  is available, changing only its creation identity prevents recovery.
  The positive and negative checks share the same native status and
  process snapshot, and restoring the original allows actual recovery.
- The original lease is archived only after two agreeing terminal and
  ownership checks, with its original bytes and evidence retained.
- A subsequent fixture passes the same supervisor's final launch boundary;
  the cancelled payload does not run again and an unrelated manual stash
  is unchanged.

This drives the present cooperative supervisor and orphan recovery code,
not integrated M1 ledger/dispatcher cancellation. It is not a generic
kill utility, or evidence for cancellation between registration and
enqueue, dispatcher death, ambiguous native mutations, timing against
other writers, or host reboot. The distinct
[M1 CI scenarios](native-pueue-testing.md) cover the isolated integration
acceptance. For detached helpers and recovery faults, see the
[supervision and orphan evidence guide](supervision-recovery.md).

## Explicit protected owned-helper acceptance

`tools/native-pueue-owned-helper.py` uses the same isolated protected source
fixture, real Pueue 4.0.5 endpoint and hash-pinned custody Python environment.
It exercises supervisor loss after durable main-payload reap, an independent
owned helper, terminal proof and the existing two-locked-sample idle/dispatch
recovery. Run within the host resource policy:

    python3 -B tools/native-pueue-owned-helper.py --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued

It does not signal a PID obtained from the native queue or a process sample,
change the real installation, replay the actual upload, or establish
ownership of an arbitrary third-party descendant.


The opt-in cooperative protocol uses the same isolated native scenario with a
separate-session worker and voluntary shutdown:

    python3 -B tools/native-pueue-owned-helper.py --pueue /opt/homebrew/bin/pueue --pueued /opt/homebrew/bin/pueued --cooperative

Unit fixtures exercise the real guardian and cooperative worker, fake readiness,
guardian loss, incomplete and conflicting proof and residual/reused identity
fences. The native scenario retains the original payload outcome and verifies
waiting-task resumption and same-request idempotence. It does not simulate
cooperation by an actual third-party uploader.
