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
  preserved. A deliberately wrong creation identity, in a temporary
  copy of this lease, cannot authorize recovery.
- The original lease is archived only after two agreeing terminal and
  ownership checks, with its original bytes and evidence retained.
- A subsequent fixture passes the same supervisor's final launch boundary;
  the cancelled payload does not run again and an unrelated manual stash
  is unchanged.

This drives the present cooperative supervisor and orphan recovery code,
not integrated M1 ledger/dispatcher cancellation. It is not a generic
kill utility, or evidence for cancellation between registration and
enqueue, dispatcher death, ambiguous native mutations, timing against
other writers, or host reboot. [#7](https://github.com/git-ksk/pueue-admission/issues/7)
remains open for full integration acceptance.
