# Release process

Use one GitHub milestone per target version. Keep roadmap phases separate. Assign issues only when their release target is agreed; move deferred issues explicitly and document the reason.

Before publishing:
- Review every roadmap exit criterion and milestone issue; closing issues alone is insufficient.
- Require passing regression CI, isolated real-daemon integration and fault/restart tests, migration and rollback evidence, and independent review.
- Verify supported platform versions, installer/uninstaller, security boundaries and operator documentation.
- Update CHANGELOG.md and README.md through a reviewed PR. Verify main CI on the exact release commit.
- Obtain maintainer approval before creating an immutable v-prefixed SemVer tag and GitHub Release. Publish release notes and verified artifacts with checksums when applicable.
- Close the milestone only after publication and verification. Never silently replace a published tag or artifact.

This is a planned process; no release or production deployment is authorized by this document.

## v0.1.1 verified protected-delivery dependency package

This is the **limited prerequisite** of #38 for #41, not a completion of
the full #38 v0.2.0 publication/migration scope. A reviewed commit is
packaged from exact Git blobs (not the working tree), including package
code, exactly the required direct helper C source and wire header,
pinned source lock, and the independently verified official
macOS arm64 non-free-threading CPython 3.14 wheels. The deterministic
ZIP uses fixed member order/time/mode and records exact version, commit,
platform, source file SHA-256/size/mode, and wheel SHA-256/size/license.
Obtain the artifact SHA-256 and revision from the trusted reviewed build
separately; a self-described archive manifest alone is not authenticity.

| Official PyPI wheel (exact filename) | Bytes | SHA-256 | License / PyPI provenance listing |
| --- | ---: | --- | --- |
| [cryptography-51.0.1-cp39-abi3-macosx_11_0_arm64.whl](https://pypi.org/project/cryptography/51.0.1/#files) | 4064259 | 2dee44de9454b6530a36f2eb8cc4945c4240b9c5684f6196b19500c5ab647fff | Apache-2.0 OR BSD-3-Clause; provenance listed |
| [cffi-2.1.1-cp314-cp314-macosx_11_0_arm64.whl](https://pypi.org/project/cffi/2.1.1/#files) | 184962 | 661c298b4821edebead0c91edd2b00374d67ad7c5a1f7a91d4442633b79d6a72 | MIT-0; provenance not listed |
| [pycparser-3.12-py3-none-any.whl](https://pypi.org/project/pycparser/3.12/#files) | 62600 | a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e | BSD-3-Clause; provenance not listed |

Official PyPI artifact metadata was checked for exact filename, size,
digest and non-yanked status on 2026-12-25. Listing provenance is not an
independent attestation verification; these are fixed reviewed file
digests. The earlier isolated experiments used 46.0.5; the candidate
updates to 51.0.1 after reviewing the
[PyCA changelog](https://cryptography.io/en/51.0.1/changelog/) and later
security corrections, with exact older/newer synthetic ciphertext
compatibility tests. Recheck supported wheel versions and security
advisories before actual publication.

With a private, exact wheelhouse containing only those three verified
files, use the reviewed source and full commit ID:

```sh
python3 -B resource_package.py --repo "$(pwd -P)" \
  --revision "$reviewed_commit" --wheelhouse "$private_wheelhouse" \
  --output "$private_artifact"
```

The test environment installs the locked local wheels using
`python -m pip --isolated install --no-index --require-hashes
--only-binary=:all: --no-deps --find-links ... -r
requirements-encryption-macos-arm64.txt` in a disposable virtual
environment. The package contains no alternate native runner, hosted Keychain/DPK
experiments, source-only test fixtures or test tools. The direct helper
source/header are exact regular Git blobs in the verified manifest; no
precompiled or globally installed helper is supplied. The owner compiles
and verifies the helper with local Command Line Tools per [protected
setup](protected-setup.md). The package installer itself uses validated offline wheel
extraction into a generation-private directory; no pip, network, global
Python modification, shell startup, Keychain, daemon, live credentials
or service configuration is needed at installation time. Paths,
permissions, exact members/hashes, duplicate and symlink archive
entries are validated. Owner read-only generation files and directories
prevent accidental modification; the doctor checks the whole inventory
against the retained artifact and its previously verified digest.
Coordinated same-UID replacement of all package files and the stored
digest is not a cryptographic provenance guarantee.

The package mode is an explicit alternative to the existing flat source
installer:

```sh
python3 -B install.py install --target "$private_target" \
  --artifact "$private_artifact" --artifact-sha256 "$reviewed_sha256" \
  --revision "$reviewed_commit" --confirm-offline
python3 -B install.py doctor --target "$private_target"
```

The doctor reports exact version/revision/artifact digest, verifies
private dependency origins and versions, linked OpenSSL, and a harmless
AEAD/HKDF self-check. Source-only opaque fixtures remain unavailable
in the installed package. New installed delivery is protected or HOLD;
the artifact alone never activates custody, creates a Keychain item,
modifies an ACL or authorizes any existing queue.

An explicit verified artifact is required for a package upgrade; an
ordinary source upgrade cannot silently downgrade a package generation.
The previous flat manifest and source generation remain valid readers,
but switching to/from a package still requires the documented offline
producer freeze/drain/private daemon stop and conservative cooperative
state guard. Installed package files and every dependency are verified
before the atomic symlink switch. A pre-switch interruption preserves the
previous active generation; a post-switch sync uncertainty keeps the
owner-only pending switch journal for inspection, not automatic retry or
rollback. An unfinished stage, switch link or switch marker blocks
subsequent operations; the installer does not delete unknown evidence.
If final marker-removal fsync fails, the owner marker is recreated only
with no-overwrite semantics when possible; any uncertainty still reports
a HOLD requiring explicit inspection of the current generation/state. Active/parked/ambiguous
registrations, busy known lifetime/health/launch locks, malformed or
orphaned direct **and** keyed waiting/launch/pending/exit evidence,
unsafe configuration/index/lease/journal or protected delivery lineage hold
the switch. The exact protected marker or root presence also fences upgrade,
rollback and uninstall, even before enrollment or first protected history.
Never remove protected state to bypass the fence. The reviewed package installer uses a pure strict schema-1 compatibility
validator matching stock #40 launch/exit checks and comparing all exact
native attempt, generation, owner and terminal-wait fields in the
private state. It does not import/execute the active flat generation or
its historical bytecode cache, nor query the native client. Unknown
schema/generation/identity or competing tokens for one native incarnation
hold the switch, and the test compares the pure validator to stock
positive and malformed identities. The active source/manifest/inventory
is independently reverified. The package rechecks cooperative lock
identities and authority/receipt proof immediately before switching.
Missing historical outcome evidence is a hold, not fabricated
terminal status; the caller still has to establish the actual native
producer/drain boundary. Existing state is never reset. A raw-only
drained namespace can explicitly roll back to a retained validated flat
generation; protected lineage must not be given to an incompatible
reader. The flat reader retains its existing unsigned manifest and
`__pycache__` compatibility; that is not the new immutable package
guarantee. This checkpoint proves old flat ↔ exact 0.1.1 package
compatibility only, not rollback to another unknown dependency package
version, or adoption of historical raw native tasks lacking receipts. Human-confirmed offline state is still required: cooperative
locks/record checks cannot prove external native producers and timers
are stopped. Unrelated manual native stashes are not adopted or changed.

A locally signed disposable Keychain and actual isolated installed Pueue
integration passed the documented limited #41 cases. The direct helper
source/header shipped here are unchanged from that test; package-only
verification does not substitute for Keychain operation. Broader #38
packaging/migration, owner reapproval, compatible protected-state
transitions, external producer inventory, grant/export/prune operation,
real deployment and approval of publication remain separate gates.
