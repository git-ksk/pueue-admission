# Isolated opaque payload experiment (#41)

This experiment is **not wired into resource-submit, installed, or enabled**.
It does not remove the current rejection or change any real queue, auth,
admission, scheduling, process recovery, or credential policy. It is an
increment toward [#41](https://github.com/git-ksk/pueue-admission/issues/41),
not issue acceptance. It uses only synthetic input on a disposable native
Pueue 4.0.5 daemon and a private test key.

## What the experiment checks

1. A raw, stashed control task shows which command, original command, label,
   cwd and client environment fields Pueue actually persists. UI redaction
   cannot erase bytes already saved in the native queue.
2. A separate queue gets a fixed worker stub and fresh opaque token, with
   generic label and private non-payload cwd. The test registers the stub
   **stashed**, checks the exact returned native identity, then seals the
   payload. After a graceful daemon restart, explicit enqueue is the only
   normal release in this fixture.
3. The worker validates the fixture's private configuration/endpoint and
   matches exactly one running stub, checking command, original command,
   native cwd, label, group, task ID and creation timestamp. The token is
   not execution authority. The authenticated envelope is bound to the
   fixture namespace, fixed route, token, task ID, creation timestamp and
   configuration digest. It contains byte-exact POSIX argv, cwd and env,
   including empty arguments and UTF-8 and non-UTF-8 bytes. The worker uses
   those bytes directly, not command string or shell interpolation. To
   distinguish runtime-injected environment fields from admission changes,
   the fixture compares its complete observed child environment against a
   direct launch under the same synthetic env map and interpreter, as well
   as checking the exact supplied values.
4. An owner-only regular file in a private directory holds the envelope.
   Cryptography's AES-256-GCM API provides authenticated encryption with
   a fresh 96-bit random nonce per seal. The PoC uses a new random key
   per fixture, not a production key store, and does not claim a production
   nonce/key-rotation policy. New records are synced and published without
   replacing any existing token record. The one-shot launch claim must be
   created and synced before invoking a child. A partially written or
   uncertain claim does not grant permission to rerun.
5. Successful bytes reach the child once; a wrong binding, missing record,
   modified ciphertext or replay is held. A separate unit test checks
   competing claims, invalid paths/types/permissions, tampering and fsync
   failure. The fixture discards child stdout/stderr before Pueue can see
   them; the child's harmless marker is a count, not a payload log.
6. The test scans actual status and persisted state (including gzip state
   and any fixture backup/log files present) for its synthetic canaries.
   It tests normal release, daemon restarts, and a deliberately repeated
   launch in the disposable queue. It does not infer concealment for an
   unobserved surface from a UI-only check.

## Run only in an isolated development environment

Use an isolated virtual environment with Python 3 and the optional
[Cryptography AEAD library](https://cryptography.io/en/46.0.5/hazmat/primitives/aead/);
the PoC was authored for `cryptography==46.0.5`. Do not install it into the
resource manager or add it to a live Python environment. Use the usual
host resource policy for tests. The unit probe and native probe are opt-in,
not new production or default CI dependencies.

    /absolute/path/to/venv/bin/python -B -m unittest discover -s tools -p test_payload_envelope_poc.py -v
    /absolute/path/to/venv/bin/python -B tools/native-pueue-payload-envelope-poc.py \
      --pueue /absolute/path/to/pueue --pueued /absolute/path/to/pueued

The native harness creates an empty temporary HOME, its own Unix socket and
state directory, and checks the endpoint belongs to the test daemon. It
never uses the default Pueue socket. No real resource job, credential,
live key, keychain, network SDK, or deployment is involved in the fixture.

## Before production integration

- Keep existing resource, cwd/repository, group, config, auth, readonly
  profile and typed Cloud Run reference validation. Integrate all direct,
  keyed, parked, legacy and parallel paths. Use the authenticated actual
  cwd and argv for existing guards, never the stub's safe cwd. Do not make
  a token or a raw CLI log a bearer authorization. Validate what env the
  current routes already allow; do not pass the caller's whole environment.
- Introduce a durable registration intent and authorization boundary for
  stash, binding, release, cancellation, lost acknowledgment, restarts and
  idempotency. The experiment's explicit stashing is a registration safety
  barrier, not a proposal to change deploy deferral or auto-replay policy.
  Define conservative HOLD and reconciliation for ambiguous fsync, key
  unavailability, and a crash between claim and execution; never auto-retry
  an uncertain attempt. Preserve the separate result/lease contracts.
- Plan independent custody for a durable scoped production key or a
  validated runtime reference. Do not copy the fixture key design into
  production. Specify retention, deletion, rotation, rollback, safe
  recovery, and future bounds. Durable exact arbitrary input after restart
  and no persistent key/reference or protected input storage cannot both
  be guaranteed. A same-UID actor with access to both envelope and key is
  outside this test's isolation guarantee.
- Native metadata is allowlisted, not sanitized with pattern matching:
  no original argv, raw cwd, free text label/reason or input environment.
  The experiment uses a generic label and does not implement protected
  history retrieval. Production needs a decision about diagnostics and
  output retention; arbitrary child output cannot be both completely
  preserved in normal history and guaranteed free of undisclosed secrets.
  Drop/limit it or keep approved private diagnostics outside native logs.
  Existing queue data, manual native calls, operator shell history, process
  listings, payload-owned logs, and unrelated backups are not retroactively
  protected by this design. Do not test with live credentials.
- Remove credential-pattern execution rejection only after the integrated
  admission/worker wire and all actual persistence surfaces are covered.
  Prove exact payload and existing authorization behavior against accepted,
  rejected, interrupted and restarted jobs in isolated native environments.
  Keep request ID, deploy scope, #37, #39 and the existing production
  install/version gates separate.
