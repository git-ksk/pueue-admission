# macOS custody candidate: source-only

This is a disabled-by-default reader candidate for Stage 3. It does not
enroll keys, change any ACL, install a helper, wire the runtime, alter the
queue or history, or enable encrypted delivery. The currently installed
provider remains unavailable. The legacy execution path is unchanged.

- `resource_keychain.KeychainCustody` implements the three read-only custody
  methods over an explicitly supplied, already connected and authenticated
  private socket. It never launches or discovers an executable and never reads
  credentials from an environment variable, argument or file. A forked copy
  closes its inherited socket before using it. The production host must not
  pass the underlying descriptor to any other process (non-inheritable only
  prevents inheritance across exec, not fork).
- `native/keychain-custody.c` is not shipped or invoked by the package. Its
  ordinary build exits 75 and has no framework dependency. Even with pins
  compiled, the native reader exits 75 before any Keychain API call: there is
  no approved way in this candidate to attest the exact trusted ACL subject.
  Later deployment pins must separately specify effective UID, deployment,
  file-based user keychain path and exact helper and host requirements.
- The staged reader is designed for only one inherited AF_UNIX stream (FD 3) from
  its effective-UID-matched, audit-token-identified actual parent. It verifies
  both signing requirements before reading each request, before opening the
  keychain and before replying. The host also needs to verify the helper and
  enforce an exact executable/source generation, not simply trust this
  module. A general shell or Python interpreter must not be the trusted
  signed host. There is no arbitrary service/account lookup or mutation RPC.
- The fixed service namespace includes the user ID and deployment. The exact
  explicitly selected file-based user keychain and both expected generic-password items
  would need to be present, accessible with UI explicitly disabled, and have
  an attested exact helper-only ACL. Public `SecTrustedApplicationCopyData`
  does not attest a trusted application's signing requirement: Apple's
  implementation returns a path. Matching that path, requiring the helper's
  running signature, and observing that reading would succeed do not prove
  the item ACL admits **only** the intended helper. The item read in this
  candidate therefore unconditionally fails closed; no private SPI or
  path-only substitute. Invalid or incomplete custody never falls back.
  Real macOS ACL authority, peer identity, signatures, prompt suppression
  and bounded helper-process lifetime remain acceptance gates.
- `identity` is format-byte 1, a 16-byte opaque key ID, and the 32-byte stable
  identity root. `epochs` is format-byte 1, big-endian generation count
  (1–128), immutable fixed-length entries (16-byte opaque key ID and 32-byte
  independent AEAD generation key), and an HMAC-SHA-256 over the domain
  separator including its terminal NUL, owner UID (network byte order),
  deployment bytes, identity ID and serialized epochs before the tag.
  Generation numbers are the 1-based entry positions. Historic reads require
  the exact existing ID and version. The identity is distinct from all AEAD
  generations, and duplicate IDs or materials are rejected.
- The small binary protocol binds replies to non-reused request nonces.
  Responses are not printed or persisted. Bytes are wiped where mutable;
  existing Python lane APIs necessarily use immutable keys in process memory.
  This is not defense against a hostile same-UID process, a privileged host,
  a compromised signed host, crash memory acquisition, or a rollback of all
  trusted state together. Only current durable lineage independently verified
  at the deployment/manager boundary can establish that an authenticated older
  epoch set is stale. The native parser requires an independent non-zero
  minimum epoch, not a number taken from the epoch item under inspection.

## Required gates before wiring

“Dedicated Keychain” means the existing macOS user's application-specific
items, not changing the system/default keychain or creating a new database
password. The OSS primary feasibility route is user-scoped file-based Keychain
with exact ACL and dedicated native launcher authority (see experiment below).
The Data Protection Keychain with an explicit application access group is a
separate optional route, held until verified provisioning; neither is shipped.
Use the dedicated native signed host in a supported user context with a
provisioning profile that authorizes its exact application identity and access
group. Do not use ordinary Python as the entitled peer. No synchronizing items
or interactive fallback; lock, entitlement and non-interactive access failures
hold. If the necessary signing, profile, user-session and API behavior cannot
be established, keep custody unavailable. File-based access remains viable
only with exact enforceable and independently verifiable ACL authority;
neither the keychain path nor the default selection supplies it.

Provisioning and rotation remain unavailable in this adapter. Use an isolated
fixture to validate explicit init/rotation across identity and epochs, then
design the enrolled writer separately: attest a previously unused deployment
before creation; protect a surviving registration/epoch floor and prevent
concurrent writers; never replace a lost identity or synthesize a new
generation during read or recovery. Never overwrite an older epoch, and
never retire automatically. Interrupted, unreadable or ambiguous mutations
hold until explicitly reconciled. Do not rely on a syntactically valid older
HMAC as proof of freshness.

Verify a dedicated closed-input signed host (fixed interpreter and modules
if embedded; no arbitrary argv/env/scripts/extensions), the helper identity,
private inherited descriptors and a verified installed generation. Check
that the broker can complete real normal traffic, refresh the private channel
safely after idle or failure, and enforce exact identity/epoch lineage on each
reconnection. No per-UID wildcard approval. Signing, ACL and role separation
must be reviewed before any real writer or installed activation is allowed.
Then check old and new queue/history, package, rollback and explicit harmless
protected canary in a maintenance window. These gates do not authorize a
release or changes to default execution.

## Source checks

`run-tests.sh`, the dependency-free regression entry point, is unchanged.
A separate mandatory step of the existing CI regression job provisions an isolated
macOS arm64 CPython 3.14 virtualenv from the existing hash-pinned binary
requirements: download the approved wheels, install offline, verify the
dependency graph and invoke `run-custody-tests.sh`. A missing dependency or
root runner fails this task instead of silently dropping coverage.

The custody suite includes synthetic socketpair tests and the same strictly
bounded native parser used by the compile-only adapter. These checks use
only synthetic inputs, and the ordinary build must return HOLD with no output.
The suites do not test real Keychain, sign or install a helper, or activate
custody.

References:
[Apple TN3137: On Mac keychain APIs and implementations](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains),
[Apple: Access Control Lists](https://developer.apple.com/documentation/security/access-control-lists),
[Apple: Keychain access groups](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps),
[Apple: dynamic code validation](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:)),
[Apple Security: trusted application path export](https://github.com/apple-oss-distributions/Security/blob/main/OSX/libsecurity_keychain/lib/SecTrustedApplication.cpp#L684).

## Unprovisioned Data Protection Keychain and installed-transition fixtures

The second Stage 3 slice adds only source/test artifacts. The unprovisioned
app-like wrapper is not installed and always returns HOLD (75), including
when built with arbitrary signing or enable flags. The macOS fixture makes
a Core Foundation dictionary with Data Protection Keychain explicitly
selected, synchronizable explicitly false, interaction denied and one exact
**synthetic** application access group. It neither invokes a Keychain
operation nor requests a value. The placeholder Info.plist contains no
entitlements. An application bundle identifier by itself is not a signing identity,
an access group grant, or evidence of a provisioned user login context.

A real adapter would need a verified profile authorizing the exact App ID
and dedicated access group and a fixed hardened, non-debug native host
plus a distinct helper with separately pinned dynamic signing requirements.
Obtain caller identity from the kernel audit token associated with the connected
peer, verify dynamic code validity against those requirements and bind the
token to effective UID, PID/incarnation and the actual parent relationship.
A matching path, same UID, PID claimed by the caller, ad-hoc signature, generic
interpreter or Team ID alone is insufficient. The user-session, prompt denial,
locked/unavailable Keychain and profile behavior still require separate
acceptance. See [Apple TN3125: Inside Code Signing: Provisioning Profiles](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
and TN3137 above. No provisioning or Keychain lookup runs in this slice;
the disabled file-based reader has not been wired to the wrapper.

The source-only transition checker compares bounded, canonical manifest
fixtures with two observations. It matches the exact owner, dedicated
identity, from/to artifacts and generations, client and daemon executable,
explicit config, socket and state path/owner/mode/device/inode, queue ID,
daemon PID/birth/boot/incarnation, and queue/ledger/claim/lease/history/outcome
digests before and after. It requires the independent deployment/generation
epoch floor, no ambiguous running work or protected submission during the
switch, and raw-default unchanged. The reversal fixture supplies the exact
known pair in reverse and the floor for the current generation. Do not treat
a caller-provided digest, identity booleans, fixture match, or snapshot
equality as real evidence; there is no manifest issuer, trusted observation
adapter, transition or rollback implementation. A future rollback must
reference the exact previously verified package/manifest pair without
lowering custody's trusted epoch floor, discarding state or rewriting queue
history. Any drift, conflicting/unknown observations or missing independent
attestation must hold pending maintenance. The maintenance gate must prove an independently
authorized historical package and manifest, fresh single-use transition
authority, and an epoch lower bound independent of the candidate or restored
state; this fixture provides none of those real proofs.
The installed status is HOLD
unconditionally, regardless of fixture output.

The native fixture uses only a disposable Pueue 4.0.5 child and actual
kernel-reported start time for that child. It compares an unchanged
stashed task and completed result, then rejects a stale endpoint fixture
after an isolated restart. Identity/profile/access-group proof, epoch
floor, boot/queue IDs, incarnation and non-Pueue history are synthetic; only
local child file/process and Pueue task observations are native. The fixture
does not switch an installation, sign anything, touch the existing queue,
or inspect a credential.

## OSS alternative: disposable hosted file-based ACL experiment

An Apple Developer account is not required to build the isolated ad-hoc
A, B and C executables in this experiment. This is not a proof that such an
identity can be deployed or upgraded without reauthorization. Apple describes
ad-hoc designated requirements as specific to the executable version in
[TN3127](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements).
The separate GitHub-hosted macOS job is the only intended execution environment.
GitHub-hosted standard runners are normally free for this public repository
([GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions));
private repositories and other runner classes can have different pricing.
Never run its mutating fixture on a real user Mac, a self-hosted runner or an
installed service. The runner is discarded even on timeout/failure.

The fixture creates one explicitly named private file-based Keychain; no
existing user Keychain is opened for item reads or writes, and there is no
default-keychain or search-list lookup fallback. Legacy file-based items do
not sync through iCloud. Before creating the disposable database it records
the default/search-list metadata, because creation may alter that list;
it restores and verifies both the exact original default and ordered list
immediately after creation and again after deleting the fixture. If the
metadata cannot be established or restored, this is a failure. The fixture
does not modify the contents of existing Keychains.

Actual non-interactive Security.framework reads by A must work. B is separately
ad-hoc signed and must be rejected by the OS when launched at its own path
and when replacing A's path, even with the **same** signing identifier.
Separately built C has a different signing identifier and is a controls-only
negative case. All three must have distinct code hashes and designated
requirements, not just different paths. A must still work after restoration. The source
checks that extra, empty, ambiguous and missing decrypt ACL structure is
rejected; an initially empty ACL and locked state are also checked against
actual OS denial. Separately the experiment attempts to revoke the same
previously readable disposable item, requiring a fresh A process to be
denied. If explicit non-interactive revocation is unavailable, that gate
remains HOLD (no UI or broad trust fallback). Missing item is a different result than denied. Password
and independent generation keys exist only in native memory; children
receive public fixture ciphertext over a private input pipe. The old and
new generations are read and checked in separate fresh child processes.
This verifies coexistence and readability, not durable anti-rollback or a
trusted monotone floor.
The one-block comparison is a test-only challenge, **not** an encryption
design or replacement for the existing AEAD format. No secret value or raw
OS diagnostic is returned. Normal cleanup removes only the disposable
database and its temporary fixture directory.

This is a platform capability experiment, not sufficient attestation of
an arbitrary installed ACL. The exported trusted-application path is not
a signing identity. Even if this job is green, an installed native launcher
must later enforce the fixed manifest, code hash/designated requirement,
actual peer audit token/PID birth, private descriptor and fixed child
runtime and script entry point. A new ad-hoc binary must require explicit
reauthorization, while preserving old keys and the independent epoch floor.
Never trust broad interpreter or all-app access. Do not expose raw-key
retrieval to arbitrary callers or pass the custody descriptor into the
payload. Locked, missing, unexpected, revoked or ambiguous state must
remain HOLD; no plaintext fallback.

File-based ACL and ad-hoc signatures do not defend against hostile same-UID
code controlling the process, privileged/root access, compromised native
launcher or memory extraction. Keychain Services legacy APIs are deprecated;
the feasibility result is OS/version-specific. The existing disabled
readers, standard installation, raw-default mode and package remain unchanged.
An unsuccessful or unobserved hosted job is a HOLD, not evidence of an OS
security defect or acceptance of real custody.

### Hosted timeout diagnosis

The capability experiment initially stopped at its native 120-second timeout in
two separate disposable hosted guests. At that point the underlying blocking
API was not known, and no access or revocation guarantee was established.
The single diagnostic amendment does not add any Keychain operation. It adds
fixed START/OK API-return markers in the native driver and reader, a categorical
security-session observation (no session ID), and a bounded private progress
monitor. OK means the API returned, not that access was granted. Only validated
stage names are reported; raw child output and paths are not replayed. The
monitor stops on 25 seconds without allowed progress, 150 seconds overall, or
64 KiB of output, and may signal only the process group that it started and
whose leader is still verified. Timeout/error means metadata restoration is
unconfirmed; discard the hosted guest. A final success still requires the
native acceptance and deletion/restore markers. This experiment now runs once
per pull request head, rather than in both automatic push and PR workflows.
If the disposable environment cannot execute the needed APIs, stop and retain
HOLD; neither broad trust nor a plaintext fallback is authorized.

## Login Keychain source integration and next maintenance gate

The primary OSS route remains the standard user's existing **login** Keychain,
not a new database, an Apple Developer account, an added search/default entry,
or a broadly trusted interpreter. The separately built source command
`resource-custody init` explicitly holds (75, no output), including arbitrary
compile-time pins. It is not installed. The SDK source has the fixed
two-item creation sequence: only an independently verified first-use,
owner-authorized exclusive maintenance gate could supply the exact
existing login reference and exact native-only access object. This gate
currently cannot attest either. No real Keychain operation is reachable.

The existing reader and explicit enrollment candidate share the service
namespace and native CF dictionary construction. Query the exact single
reference (not the default), the fixed owner/application/deployment generic
password service, all matching attributes/references but no secret data.
An add specifies `kSecUseKeychain`, a fixed identity/epochs account,
`kSecAttrAccess`, and file-based/non-synchronizing flags; it has no default
or search-list selection fallback, DPK access group, or generic reader.
Both item records must be independently attested before data access.
An unknown account, duplicate/partial records, wrong ACL, unknown target,
locked state or unresolved lineage holds. The explicit init SDK candidate
generates distinct random identity/HMAC and first AEAD material, checks
the canonical record shapes and HMAC, and uses only `SecItemAdd` after
a second namespace-empty check. It never overwrites an item or silently
cleans up a partial insertion. Even the unreachable two-add success
branch holds pending verified durable enrollment and a separately committed
monotonic floor. The source does not implement rotation or retirement.
The actual local database inode can legitimately change during Keychain
operations: neither path nor pinned historic inode proves login identity
or current item authority. Do not derive authority from a pathname.

The isolated process harness introduces a real native binary receiving
only the existing disposable MockCustody snapshot over a private socket;
the frozen native parser and HMAC return scoped synthetic results to
`KeychainCustody`. This provider is injected through the existing
`ProtectedSourceTransport` only when the already verified owner-only
synthetic root has the exact fixture marker and pinned fixture binary.
The normal source/installed provider is unchanged. Real isolated Pueue
direct and keyed/restart delivery, pre/post rotation generation reads,
receipt identity and explicitly authorized bounded v5 export use the
same existing production-shape lane. Actual payload exec checks its
own open descriptors and must receive no custody socket. Synthetic
seeding is not a real custody reader and does not establish a durable
floor, live ACL, or per-request live custody refresh.

A separate native fixed-launch test starts one build-time SHA-pinned
Python launch executable, exact post-exec interpreter image (macOS
framework launchers may differ), and one fixed SHA-pinned synthetic script under a
closed argument schema, isolated Python flags and an empty child spawn
environment (the two platform-created locale/text-encoding values confer no authority). A private post-exec socket connection provides the actual
child kernel audit token, effective UID and expected PID/birth; dynamic
code validation is checked against the interpreter's exact designated
requirement, and file digest pins are rechecked. The process owns its
child and socket lifetime. This is intentionally not a raw-key broker
and sends only a fixture challenge. A socketpair inherited by a spawned
child identifies the creator, not that post-exec child's identity; it
must not be used as evidence of the child signature. The test-only
broker authenticates the parent creator and never claims installed
signing authority. The fixture launch and the native wire provider are
two complementary checks, not proof of a combined real launcher.

### Finite next gate (not authorized by these sources)

1. Separately authorize a **single** harmless synthetic item in the
   existing user login Keychain. No new database/lock/default/search-list
   change. Explicitly choose and independently verify the owner-selected
   existing login reference (user security context, current exact reference
   and owner), then verify native-only signed executable identity and ACL
   authority, exact dedicated synthetic service/account, non-synchronizing
   file-based scope and absence of that synthetic item. Stop before mutation
   on interaction, wrong/ambiguous reference, missing ACL proof or unsupported
   OS behavior. With explicit approval only, add the synthetic item using
   that reference and exact access object, prove noninteractive authorized
   read and exact scoped deletion, and recheck original default/search
   metadata. No existing item read or modification and no real key.
2. Produce a distinct native launcher package generation, with released and
   externally pinned artifact manifest covering exact host hash/DR,
   interpreter, fixed entrypoint, import/dependency closure and immutable
   owner-only installed generation. The native launcher must verify itself
   and this manifest before spawning one fixed child. Authenticate the real
   post-exec peer from audit token, PID birth/parent, UID, expected code
   signature plus verified complete runtime/entrypoint; close all unrelated
   FDs and never allow the payload to inherit the private custody channel.
   Do not trust arbitrary Python, dynamic user scripts or caller-supplied
   paths. Protected route arguments require a separate bounded authentic
   operation channel (no arbitrary launch/getter RPC). In an ad-hoc OSS
   installation a changed code hash/DR requires explicit reauthorization;
   retain the old package/key and independent floor until verified.
3. Require exact enrolled native-only ACL (including owner/other decrypt
   subjects and authorization semantics), signed enrollment and independently
   durable anti-rollback/first-use witness; verify real item read/rotation,
   interruption and restart without losing old generations. A missing
   witness or partially added item is not permission to regenerate. Only
   after separate managed install/endpoint proof, rollback, existing queue/
   history identity and harmless protected canary may an operator consider
   activation. Default raw mode and historical state must remain unchanged.
   No release, activation, signing/account registration or actual key use
   is implied by this source test.

Default regression and package contents remain unchanged. The standard CI
regression job runs the additional source suite using the hash-pinned wheels
and Pueue binaries. The earlier real disposable Keychain capability
experiment is now a distinct opt-in workflow-dispatch job, not rerun on each
source-only PR update. The same-UID/root/process-memory threat limit remains;
the scope is at-rest/argv/log protection and fail-closed known authority.
See [TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains),
[SecItemAdd](https://developer.apple.com/documentation/security/secitemadd(_:_:)),
[kSecAttrAccess](https://developer.apple.com/documentation/security/ksecattraccess),
and [TN3127](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements).


### Separate proof ref for official signed CPython

The previous managed source-only peer trial held at the static signature
of the actual Homebrew interpreter image (not the outer launch executable).
Native synthetic protected-route direct and keyed/restart/rotation and explicit
output checks independently passed. A read-only official CPython 3.14.11
package inspection verified its published SHA-256, PSF installer signer and
strict signatures of the standard GIL Python app, exact inner executable,
outer launcher and linked library. However the packaged Mach-O files use the
absolute framework path under `/Library/Frameworks`; an isolated extraction
on a user's Mac is not a relocatable interpreter.

The new **separate proof branch** can therefore request one explicitly
authorized `workflow_dispatch` using a standard disposable GitHub-hosted
macOS runner. This is not enabled by a push or PR and it cannot start the
separate real-Keychain capability experiment on the proof ref. The proof
uses only the official 3.14.11 installer, pinned digest and PSF installer
signer, with no existing canonical 3.14 framework permitted in that guest.
After canonical installation it revalidates the exact outer/inner/framework
hashes, strict code signatures and PSF Developer ID requirements, enclosing
app resources, actual process image, CPython version, arm64 and GIL.
It runs only the fixed native launch fixture with the independently pinned
script and **synthetic challenge**, kernel audit token, child PID/birth,
dynamic code validity and bounded cleanup. No real Keychain query, item,
database, ACL, credentials, operational keys, installation on a user's Mac,
resource service, or live queue is involved. No cache or artifact upload.
Failure or unavailable runner is HOLD; do not automatically retry.
A successful proof is evidence of the tested official interpreter and
synthetic peer only; it does not authorize the real login item, production
launcher/import closure, installation or release.

#### Existing framework proof candidate (no installer)

The one authorized manual proof run at this ref held before download or
installation because the stock macOS runner already had the canonical
3.14 framework. The exact image's software report includes Python 3.14.11,
and the public image generation script and Python release asset setup
template install the Python.org package into that framework path and use
toolcache symlinks. These facts are **not** actual image or signature proof.
The ordinary source regression reached the independent native delivery
wire cases, but the launcher stopped at the coarse initial pin gate;
its exact failing field was not recorded.

The next source candidate removes installer execution entirely. It
would download and authenticate the same fixed official package and
expand only a private reference copy; it accepts the existing canonical
Python framework only after exact executable/library hashes, enclosing app
resource seal and Info.plist equality, four strict signatures and PSF DR
requirements, root-owned non-group/world-writable immutable import tree and
reference comparison. It uses an owner-only copy of the reviewed fixed
script, isolated flags including a private empty pycache prefix (with
-S excluding site-packages), verifies the exact expected import paths
and dynamic loaded image scope/hash/signature against the reference, and
requires the actual spawned image, peer token and child birth. Only OS
system image paths or exact canonical distribution images are accepted.
Any missing, changed or unverified state HOLDs; there is no installer,
framework modification, replacement, new signature, DYLD override or
arbitrary path fallback. The ordinary fixture also uses a private copy of
the script and emits bounded categorical pin failure roles; it still
fails if runtime pins do not verify. No proof run is authorized by this
source edit; the previous one-trial approval is exhausted.
