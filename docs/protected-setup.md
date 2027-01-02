# Protected v0.1.9 clean installation (isolated target only)

This procedure creates a new independent private queue. It does not migrate or
change your existing Pueue daemon, default configuration, history or keys.
Check [GitHub Releases](https://github.com/git-ksk/pueue-admission/releases) for
publication status and the reviewed v0.1.9 artifact. Obtain the full Git revision
and checksum independently before using it; a repository checkout or candidate
archive alone does not establish publication.

## Cutover and rollback boundary

Stop intake and drain the old queue before switching producers. Account for
every Running, Queued, Paused, Stashed and revoked task. Resolve each pending
registration, lease and cleanup fence with the old manager. Leave a shared
queue untouched. An unresolved task or ambiguous external effect blocks cutover.

A v0.1.7, v0.1.8 or v0.1.9 installation can have an accepted request without a native row.
Stop producers first. Check outstanding [durable receipts](operator.md#durable-unit-receipts).
Resolve them before switching, uninstalling or rolling back. Preserve the
encrypted intake file and its cancellation history with the original state.

Preserve the complete old private HOME at its original path, including
`.config`, `.local/bin`, `.local/admission-versions`, `.local/state` (registry,
keys, queue, anchor, outcomes, logs and journals), `private-client` and
`Library`. Record the old executable paths, timer declarations, selector and
shim configuration separately. Disable the old instance's actors only after
authorized drain. Treat that instance as offline. A new absent sibling HOME
isolates its empty native queue without deleting or moving the old database.
Never point the new generation at old keys, a shared socket or old aliases.

Before accepting new work, verify the new package, empty queue and authenticated
genesis. If verification fails, leave intake stopped, preserve the failed HOME,
stop only its owned actors and daemon, then select the original unchanged HOME
and original executables. Run the matching old doctor and check the old native
identity, receipts and fences before resuming. After any new submission first
reconcile both instances separately. Request IDs do not deduplicate across
installations. Do not replay work on rollback.

## Install and prepare

Requirements: Apple Silicon macOS 15, Homebrew CPython 3.14 and Pueue 4.0.5.
No Apple Developer account, native Keychain helper or signing tools are needed.
With your normal HOME and a **new short canonical absolute path**:

```sh
umask 077
chmod 400 "$private_artifact"
python3 -B install.py initialize --confirm-instance "$private_target" --target "$private_target" \
  --artifact "$private_artifact" --artifact-sha256 "$reviewed_sha256" \
  --revision "$reviewed_commit" --confirm-offline
python3 -B install.py doctor --target "$private_target"
HOME="$private_target" "$private_target/.local/bin/resource-protected-setup" prepare --confirm-private
```

`prepare` creates the private endpoint, exact queue config and deny-only legacy
client. It does not start a daemon, create a key or enable dispatch. Do not share
the new target with an existing queue. A partial existing setup is HOLD; do not
remove records to retry. Doctor reports custody **metadata only**; just finding a
key file is not confirmation that it is usable.

## Start only the isolated native daemon

Use canonical absolute paths to the **reviewed** Pueue and Pueued 4.0.5 binaries.
Set `client` and `daemon` to the actual executable paths (resolve Homebrew
symlinks first); both must be in the same directory. In a dedicated terminal:

```sh
umask 077
q="$private_target/.local/state/resource-protected-v1"
export HOME="$private_target" TMPDIR="$q/tmp"
export XDG_CONFIG_HOME="$q/conf" XDG_DATA_HOME="$q/data"
export XDG_STATE_HOME="$q/state" XDG_CACHE_HOME="$q/cache" XDG_RUNTIME_DIR="$q/run"
"$daemon" --config "$q/queue.yml"
```

Keep that foreground daemon running. In a second terminal set the same `HOME`,
XDG and TMPDIR variables and use the **explicit** config every time. Confirm the
new queue is empty and the PID belongs to this exact daemon, not your usual
Pueue. Configure only this new queue:

```sh
"$client" --config "$q/queue.yml" status
"$client" --config "$q/queue.yml" parallel 1
"$client" --config "$q/queue.yml" group add unit --parallel 4
"$client" --config "$q/queue.yml" group add cloud-review --parallel 4
"$client" --config "$q/queue.yml" group add build --parallel 2
"$client" --config "$q/queue.yml" group add heavy --parallel 1
"$client" --config "$q/queue.yml" group add opportunistic --parallel 1
```

## Explicit one-time activation (initialization)

Keep producers and timers stopped. Confirm the actual daemon PID from your own
foreground process and the matching private PID file, socket and empty queue.
Do not infer authorization solely from a PID file. Run one explicit command:

```sh
HOME="$private_target" "$private_target/.local/bin/resource-protected-setup" activate \
  --confirm-private --client "$client" --daemon-pid "$verified_daemon_pid" --enable-dispatch
```

The command checks the prepared config, owner-only directories, daemon identity,
canonical executable, empty native queue and group capacities. It initializes
one random identity key and one separate AES-GCM encryption key in `custody/`
(0700) / `keys-v1.json` (0600). Starting with v0.1.6, it first durably
records the private CLOSED initialization intent, then initializes an empty
authenticated history index, manager identity, generation commitment, root
and independent anchor. The final owner-private ACTIVE marker is published
last; until then neither producers nor the protected dispatcher may operate.
It never prints either key. The new private installation has its own queue and
epoch; this is not a history migration, and numeric task IDs from an older
queue do not establish identity in this one. On any interruption, preserve
all evidence and inspect the outcome; do not delete state or retry setup
blindly. There is no compatible upgrade into v0.1.9. `--enable-dispatch` explicitly
allows automatic parked intake; the owner separately schedules the existing
`resource_park.py service-tick` against this exact private HOME. Omit this option
if parked intake is not wanted. No timer or launchd installation is automatic.
From the same explicitly selected private environment, the existing tick entry is:

```sh
HOME="$private_target" /opt/homebrew/bin/python3 -I -B -c 'import sys;sys.path.insert(0,sys.argv.pop(1));import resource_park as p;p.main()' "$private_target/.local/bin" service-tick
```


Keep the existing producer `--request-id` contract; e.g. from a dedicated work
folder, using the **absolute private CLI** rather than your normal PATH:

```sh
HOME="$private_target" "$private_target/.local/bin/resource-submit" unit \
  --request-id "$stable_id" --label "$label" -- /absolute/path/to/command
```

For ordinary protected submissions, the owner can explicitly select
the registered login HOME for the payload while keeping the manager in its
separate private HOME. For example, after storing the original login home in
`login_home`, and using the same private command as above:

```sh
HOME="$private_target" "$private_target/.local/bin/resource-submit" unit \
  --payload-home "$login_home" --request-id "$stable_id" --label "$label" -- /absolute/path/to/command
```

`--payload-home` accepts only the current UID's registered canonical account
home, owned by that UID and not writable by other users. The producer and
worker recheck it. It overrides only the HOME byte value in the existing
protected environment allowlist; PATH, TMPDIR, locale and other allowed values
are preserved, and arbitrary environment variables are not added. The manager's
private HOME, queue, custody, policy and locks remain unchanged. The selected
HOME is part of the encrypted payload and request identity, not native task
arguments or metadata. Do not reuse a request ID with a different effective
HOME. Raw legacy receipt lookup cannot prove explicit HOME equality and holds.
Omission preserves the existing private-HOME contract. For an ordinary
protected deploy, use `deploy --payload-home "$login_home" --label "$label"`
without a request ID. Existing deploy exclusivity, pre-launch deferral,
authorization and no-replay rules still apply; a missing/uncertain receipt
must not be resubmitted automatically. The option is not supported for Cloud
Run reference, special read-only or parallel routes. This option alone is not shared-queue migration or authorization to
copy or expose credentials; payloads may use their regular runtime credentials
under the existing operator policy. Shell history and child-managed files/logs
remain outside the manager protection boundary.

Normal protected reads are noninteractive and never
create, replace or rotate key material. Missing, changed, malformed, insecure
or unknown lineage, including the unreleased old provider format, is HOLD.
Do not delete the activation or key file to bypass a HOLD.

## Security boundary, backup, restart and cleanup

The file protects queue persistence and the manager's bounded encrypted
outputs from accidental disclosure, not execution under your own UID or root.
Any process that reads both keys and encrypted history can decrypt it. The keys
are **not encrypted in the key file**. Use FileVault and owner-only protected
backups; keep a consistent private copy of the key and matching state only if you
need recoverability. A lost key means protected history cannot be recovered.
Never put the key directory into Git, a public/shared backup, arguments, env,
logs or support messages. Caller shell history, process inspection, variables,
child-managed files/logs, and external side effects are out of scope. Old raw
history is not rewritten. No claim of secure erasure on SSDs or snapshots.

On graceful private daemon restart, stop producers, retain the exact native
state and registered history, and verify the new foreground daemon identity,
owner/socket/PID, same queue/config and unchanged rows. The old `worker-authority.json`
intentionally fails. Only after that owner verification, replace its PID with the
new confirmed PID (same deployment and canonical client) atomically in the
owner-only private directory. Never bind another queue or automatically recover
an uncertain state. The reviewed fixture exercised this exact restart and
same-request dispatch without replay. Broader upgrade/rebind automation is not
provided. For maintenance, freeze the dispatcher, drain native work and stop only
your private daemon; do not modify global configuration. Unknown/protected or
partial state prevents installer upgrade, rollback and uninstall. Retain the
matching generation and key until separate explicitly reviewed migration/removal.

## Automatic terminal retention

From the exact private HOME, inspect `resource-history-maintenance status`.
The owner can run `resource-history-maintenance enable --confirm-retirement`
to create an authenticated policy and a generation-pinned private LaunchAgent
declaration at `.local/state/resource-protected-v1/history-v6/retirement-agent.plist`.
Review the absolute executable, HOME and label before loading that plist in
the owner's launchd domain. Enablement alone never loads a service.
`resource-history-maintenance disable --confirm-retirement` stops new retirement
transactions. Unload only that instance's declaration.

The scheduled v0.1.9 actor runs `batch`, reselecting under fresh locks
before each operation. It stops after four operations or when too little
of the shared twelve-second start budget remains for safe cleanup.
An already-started transaction must finish safely. A manual `tick` still
performs one action. Each action can archive one fully proven terminal job or remove one previously
archived native row after checking the stored proof. It preserves the native tail,
dependency targets, request identity and replay protection. Active leases,
Running, Paused and Queued work defer the whole tick. Sustained activity may
therefore require a deliberate idle window. An enabled policy holds new work at
112 hot or 128 native rows by default. Review status and the oldest eligible
jobs before intervening. Never repeat an uncertain removal, delete the journal
or clear evidence by hand.

The actor verifies and archives owned helper records with the matching
launch and exit records. Incomplete helper evidence holds that candidate
while other eligible jobs can still be retired. A selection timeout records
`BUDGET` when the actor can revalidate its authority. For enabled policies,
`status` reports `stale: true` if there is no health sample, its timestamp
is in the future or it is older than two configured intervals. Check the
actor and its access to the manager before relying on an older success.

## Existing host facade

A host operator may bind a verified fresh instance to the existing handoff
lock after drain. Keep the original selector CLOSED while preparing shims.
Selector schema 3 binds the exact generation, activation digest and the
fresh history tuple. An independent owner-only
`.local/resource-fresh-selection-v1.json` in the new manager pins the
canonical host route directory and the SHA-256 of the exact ACTIVE selector
bytes. Publish ACTIVE last under the exclusive handoff lock. Changing the
selection or removing the selector holds the pinned instance. Never replace
its pin to resolve a mismatch. Schema 1 and 2 cannot select a fresh instance.
The old legacy quarantine fence still applies to the facade. No protected
history or payload keys are imported. Standalone installs need no selector.

The signed health sample records observation time in `last.time` and the
last completed archive or removal in `last.last_success`. The selected
row's age and `oldest_eligible_age_seconds` describe the pre-action scan.
A null age means eligibility was unavailable or no candidate was found.
`PENDING_RESERVATION` defers maintenance even after workers exit.
Check `pending_claims` and `reserved_pressure` when HOT still appears below
the limit. An attempted claim can already be bound, so reserved pressure
is unknown until that handoff is resolved. Restore a missing working
directory or use the authorized cancellation procedure for an unattempted
request. Keep the reservation until confirmed.
