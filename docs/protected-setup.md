# Protected v0.1.1 owner setup

This is a new isolated installation procedure for an owner who controls the
Mac and its private Pueue daemon. It is not an automatic enrollment tool,
a production migration, or permission to change an existing installation.
The disposable installed-path acceptance used this design. General-owner
Keychain provisioning, helper reapproval and compatible protected update/
rollback are still separate acceptance work. Stop on an unexpected step;
do not bypass HOLD or copy the test fixture into an existing queue.

## 1. Install the reviewed private package

Requirements: Apple Silicon macOS 15, Homebrew CPython 3.14 at
`/opt/homebrew/bin/python3`, Pueue 4.0.5, and Apple Command Line Tools
(`/usr/bin/cc`, macOS Security/CoreFoundation SDK, `/usr/bin/codesign`).
No Apple Developer membership, Developer certificate, entitlement or
notarization is required for the locally built ad-hoc helper. If the
compiler/SDK is missing, install it yourself with Apple's supported
procedure; the package does not install tools.

Keep your usual HOME for package installation. Choose a short,
canonical, absolute new private target path (the endpoint socket path
must fit the native Unix socket limit). Obtain the reviewed release
artifact, its independently verified SHA-256 and full source revision
from the maintainer. Never trust only the archive's self-described
digest. Use the matching reviewed installer (see [release process](releasing.md)):

```sh
umask 077
python3 -B install.py install --target "$private_target" \
  --artifact "$private_artifact" --artifact-sha256 "$reviewed_sha256" \
  --revision "$reviewed_commit" --confirm-offline
python3 -B install.py doctor --target "$private_target"
```

Save the printed immutable generation. The installed artifact includes
the exact `native/keychain-direct.c` and `native/keychain-custody-wire.h`
as read-only manifest-verified regular files. It does not contain a
precompiled generic helper or the old native research runners. Do not
build the helper from a different checkout or change the installed
generation. The package starts neither a daemon nor a Keychain operation.

## 2. Prepare an independent endpoint

With all scoped producers and timers stopped, use only the new target
and an explicitly separate Pueue configuration; never use the normal
Pueue default socket or existing daemon. Confirm that the target's
`.local/bin` resolves to the verified generation and that the target's
configuration selects its own `private-client` path. For a fresh
protected-only installation, a private executable at that path which
returns 75 is sufficient to deny accidental legacy/default fallback
(the protected endpoint uses its separately verified explicit native
client):

```sh
(umask 077; set -C; printf '#!/bin/sh\nexit 75\n' > "$private_target/private-client")
chmod 700 "$private_target/private-client"
```

Under the target's owner-only `.local/state`, create a new
`resource-protected-v1` directory (0700), and its owner-only directories
`data`, `run`, `tmp`, `conf`, `cache`, `state`, `envelopes`,
`diagnostics`, `custody`, `output-control` and `output-exports` (0700).
Partial existing state is a HOLD; do not remove it to retry. The exact
`queue.yml` format is defined by `ConfiguredEndpoint.verify()` in the
installed `resource_delivery.py`. For a new existing private endpoint
directory, this creates that file once with the exact byte format
(JSON is YAML-compatible), with no extra keys or trailing newline:

```sh
endpoint="$private_target/.local/state/resource-protected-v1"
python3 -I -B - "$endpoint" <<'PYTHON'
import json, os, stat, sys
from pathlib import Path
q = Path(sys.argv[1])
st = q.lstat()
assert q.resolve() == q and stat.S_ISDIR(st.st_mode)
assert st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700
queue_config = json.dumps({"shared": {
    "pueue_directory": str(q / "data"),
    "runtime_directory": str(q / "run"),
    "unix_socket_path": str(q / "p.sock"),
    "unix_socket_permissions": 0o700,
    "pid_path": str(q / "p.pid"),
    "alias_file": str(q / "aliases.yml"),
    "use_unix_socket": True,
}}).encode()
fd = os.open(q / "queue.yml", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "wb") as f:
    f.write(queue_config)
    f.flush()
    os.fsync(f.fileno())
PYTHON
```

Use the verified absolute Pueue executables and this explicit config for
every native operation. Start only the isolated foreground daemon with
the private HOME and XDG config/data/state/cache/runtime directories
inside this endpoint; ensure TMPDIR is also private. The existing
[native fixture example](../tools/native-pueue-restart.py) shows the
explicit per-process environment and config/socket/PID shape; it is
test code, not an installer. Check Pueue client and daemon versions,
the actual owned daemon process identity, exact socket path/mode 0700,
PID file owner and matching daemon PID, and an empty queue. Configure
only this empty queue's capacities: default/heavy/opportunistic 1,
cloud-review/unit 4, build 2. No other daemon/queue is involved.

Generate and retain one new deployment identifier (32 lower-case hex
digits, nonsecret) for this namespace. After confirming the running
owned daemon identity and the canonical nonsymlink client executable,
create `worker-authority.json` (0600) under the endpoint with exactly
`{"queue":"<deployment>","pid":<actual-owned-daemon-pid>,"client":"<canonical-absolute-client>"}`.
Do not infer authority from just a PID file. Do not replace this record
or the deployment on uncertainty. After an orderly restart, the old
record intentionally fails; an owner must re-establish the exact
daemon/socket identity, same config/queue and unchanged durable history
before recording the new authority, with scoped producers still stopped.

## 3. Build the dedicated direct Keychain helper

Build from the two manifest-verified source files in the installed
generation (not from a mutable source checkout). Keep the future
Keychain and operation lock under the endpoint's 0700 custody directory:
`queue.keychain-db` and `operations.lock` (private owner regular files,
never symlinks or links to another installation). Prepare an owner-only
build header outside the immutable generation; substitute the actual
numeric owner UID, the 16 bytes of the deployment ID, and the exact
canonical absolute paths. This header contains no secret material.

For a new owner-controlled header at a chosen private path (`pins`),
after setting `custody` to the exact canonical directory and
`deployment` to the retained 32-digit identifier:

```sh
python3 -I -B - "$custody" "$deployment" "$pins" <<'PYTHON'
import json, os, re, stat, sys
from pathlib import Path
custody, deployment, pins = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
st = custody.lstat()
assert custody.resolve() == custody and stat.S_ISDIR(st.st_mode)
assert st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700
assert custody.as_posix().isascii() and not any(ord(c) < 32 for c in str(custody))
assert re.fullmatch(r"[0-9a-f]{32}", deployment) and deployment != "0" * 32
assert pins.is_absolute() and pins.parent.resolve() == pins.parent
uid = os.geteuid()
assert 0 < uid < 2**32
data = (
    f"#define PUEUE_DIRECT_OWNER_UID {uid}\n"
    "#define PUEUE_DIRECT_DEPLOYMENT {" + ",".join(map(str, bytes.fromhex(deployment))) + "}\n"
    "#define PUEUE_DIRECT_KEYCHAIN_PATH " + json.dumps(str(custody / "queue.keychain-db")) + "\n"
    "#define PUEUE_DIRECT_LOCK_PATH " + json.dumps(str(custody / "operations.lock")) + "\n"
)
fd = os.open(pins, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="ascii") as f:
    f.write(data)
    f.flush()
    os.fsync(f.fileno())
PYTHON
(umask 077; set -C; : > "$custody/operations.lock")
```

For example, if your variables already point to the exact reviewed
generation (`generation`), privately prepared header (`pins`) and new
custody directory (`custody`), use:

```sh
umask 077
/usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror \
  -Wno-deprecated-declarations \
  -DPUEUE_DIRECT_CUSTODY_HEADER="\"$pins\"" \
  "$generation/native/keychain-direct.c" \
  -framework Security -framework CoreFoundation \
  -o "$custody/keychain-direct"
chmod 700 "$custody/keychain-direct"
/usr/bin/codesign --sign - --identifier local.pueueadmission.direct \
  "$custody/keychain-direct"
/usr/bin/codesign --verify --strict "$custody/keychain-direct"
shasum -a 256 "$custody/keychain-direct"
```

These build instructions are for a new owner-controlled target only.
Retain the exact verified hash. Do not rebuild/re-sign over an enrolled
helper, copy another user's helper, or replace it while work exists.
A different helper's ACL authorization and key continuity require a
separate owner decision. The ordinary runtime never adjusts an ACL.

## 4. Explicitly enroll a dedicated Keychain item

This is the owner-only manual boundary, not a convenience provisioning
utility in the release. Use an authorized macOS Keychain mechanism that
allows an explicit dedicated file-based chain. The accepted disposable
test used the direct Security framework APIs with interaction disabled
to create only its dedicated chain and nonsecret placeholder. The
tested owner enrollment sequence was:

1. Record the existing default and ordered search-list metadata without
   reading any existing items. Create a new dedicated file at the exact
   pinned path using an explicitly selected file Keychain
   (`SecKeychainCreate` with no prompt, a private in-memory password).
   Exclude the new chain from the default and search list; verify the
   metadata did not change. Never call global default/search setters to
   repair an unexpected result.
2. Confirm the dedicated chain's exact path, owner and unlocked status;
   search only that chain for the fixed service/account below and
   require that no matching item exists.
3. Reconfirm the exact signed helper path and recorded SHA-256 from
   step 3. The fixture constructed a trusted application reference with
   `SecTrustedApplicationCreateFromPath` for that helper and a
   `SecAccessCreate` item ACL containing only that application. The
   owner approves this scoped item access, never unrestricted access.
4. Create only the nonsecret placeholder in the verified dedicated
   chain, then immediately check returned item ownership with
   `SecKeychainItemCopyKeychain` and the default/search-list invariant.
   If the result is ambiguous or any metadata changed, stop without
   initializing key material. Some legacy Keychain APIs may fall back
   to a different chain if the intended target is absent.

This describes the tested API sequence, not a new executable enrollment
utility. A general-owner initial UI/ACL procedure has not yet passed
acceptance. If the owner needs assistance with that step, do not
substitute Keychain-wide permissions or an unreviewed automatic setup.
Do not use a command that adds the chain to the global search list or
places a real password/key in process arguments. If your existing
Keychain UI/workflow cannot create and select the dedicated file
without this invariant, stop and obtain assistance instead of modifying
login/System/iCloud Keychains or their ACLs.

Verify the dedicated path, its owner, regular single-link private
file and unlocked state. Create only the exact generic-password item
in that chain:

* Service: `pueue-admission.direct-v1.<numeric UID>.<deployment>`
* Account: `material-v1`
* Password data: the literal **nonsecret placeholder**
  `PUEUE-ADMISSION-ENROLL-V1` (not the chain's password or a real key).

Authorize that item for only the exact locally verified signed helper,
not all applications, an interpreter, a wildcard or a different
Keychain. Do not read any existing item or disclose a chain password.
The operating system can hold if the ACL or owner presence is absent.
Confirm the item belongs to the exact dedicated chain, not a fallback
item by the same name in another chain. The runtime will not create an
item, accept a duplicate, elevate permission, show a prompt or fall
back to another chain.

With the same owner, manager gate held, all producers/ticks stopped and
empty protected history/diagnostics and no manager proof, use the
installed `DirectKeychainCustody(scope, helper, helper_sha256,
maintenance=True).create(scope, history=..., diagnostics=..., manager=...)`
method exactly once on this verified placeholder. The scope must match
the numeric owner, application `pueue-admission` and deployment. Use
the exact owner-only envelope/diagnostic directories and private state
root from step 2. Import the code only from the verified installed
generation under the private HOME; do not invoke a source fixture.
The manager gate is `resource_runtime.Gate`. The verified runtime
sequence below describes the API calls after the installed imports,
private HOME, exact namespace paths and reviewed helper hash have
already been verified. It must not be run against an existing or
partially initialized namespace:

```python
scope = CustodyScope(os.geteuid(), "pueue-admission", deployment)
provider = DirectKeychainCustody(scope, helper, helper_sha256, maintenance=True)
with rt.Gate(wait=10):
    provider.create(scope, history=endpoint / "envelopes",
                    diagnostics=endpoint / "diagnostics", manager=rt.S)
    identity = provider.identity(scope)
    current = provider.current_encrypt_key(scope)
    if identity.version != 1 or current.version != 1 or identity.key_id == current.key_id:
        raise RuntimeError("HOLD: unexpected fresh references")
    # Keep the gate through the activation checks and publication below.
```

The helper generates the material in memory and only replaces the
exact enrolled placeholder after its compare-and-set check, then
verifies the new blob. The fresh identity/current readback above checks
the version-1 references are distinct. Never print, export or put
their key bytes in arguments or environment variables. The example
shows the critical API calls only; the gate must remain held through
the complete procedure, not be reacquired for marker publication. Any unknown result or authorization
problem is HOLD; do not invoke create again, replace the item, or
rotate automatically. An explicitly authorized rotation uses
`rotate(scope, expected=KeyRef(current.key_id, current.version))` on
the previously observed current reference; a stale expected reference
must fail rather than rotate twice. Verify fresh metadata afterward
without logging key material. Keep earlier references and keys for
historical decryption; never automatically retire or recreate them.
Rotation and alternate-helper reapproval remain separately authorized
owner procedures.

After successful endpoint verification, key initialization and fresh
readback, publish the owner-only activation marker
`resource-protected-delivery-v1.json` in the state root (0600, atomic
no-overwrite publication and directory sync, under the gate). It has
exactly schema 1, deployment, the validated manager config digest,
SHA-256 of the exact queue config bytes and the verified helper SHA-256,
with field names `schema`, `deployment`, `manager_config`,
`queue_config` and `helper_sha256`. It contains no keys. The installed
`ConfiguredEndpoint.verify()` and `resource_runtime.CONFIG.identity_digest`
supply the exact values. Verify the marker, dedicated endpoint, installed
generation and custody readback before resuming only scoped approved
producers. Creation of a partial marker/root is not permission to delete
it and try again. Keep the dedicated Keychain unlocked by an explicit
owner action only when you intend protected work to run.

## 5. Smoke check and normal use

Under the private HOME and a dedicated working directory, enable the
existing owner-only keyed intake marker as documented in the
[operator guide](operator.md). Run one harmless synthetic keyed
request with a fresh stable request ID, then one existing service-tick
when resources permit. Check native Done plus the child result with
`resource-status --json --task <numeric-id>`; confirm the same keyed
request returns the same ID without execution. The existing
`resource_park.py service-tick` emits its dispatch ID on stdout and fixed
WAIT/HOLD categories on stderr. A WAIT does not authorize a manual
reinsert or retry. A partial-reconciliation/uncertain native action
is HOLD for investigation, never replay or direct native enqueue.
Do not proceed with your ordinary workload if the smoke check fails.

Protected inputs include the manager's supported argv, working
directory, allowlisted environment, label, stable request ID and
bounded diagnostic data. Credential-like spelling is not an admission
criterion. Existing resource/exclusivity rules and noncredential
authorization remain. Ordinary v2 heavy is exclusive; the historical
parallel extra route requires an exact legacy managed primary. No new
parallel policy, real deployment or historical plaintext rewrite is
introduced. Private storage contains authenticated/encrypted payloads
and bounded diagnostic captures (up to 16 KiB per stream, 7-day policy,
32 MiB budget); grant issuance, export/prune operational acceptance and
retirement are separate work. The owner can observe own live process
memory/arguments; shell history, child-created files and external
side effects are not protected by this manager.

Missing, locked, changed or revoked Keychain/endpoint authority causes
HOLD, without plaintext fallback, automatic unlock/recreation/rotation
or replay. Freeze and retain the entire namespace if anything is
uncertain. The protected marker/root itself fences package upgrade,
rollback and uninstall; an older reader must not be substituted.
Do not remove the marker, reset the queue, or rewrite old history to
bypass the fence. Public v0.1.1 release approval and any actual installed
deployment/migration are separate decisions.
