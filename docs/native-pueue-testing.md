# Native Pueue transition and restart check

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
only stops the daemon and task it created; never point a test at your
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
