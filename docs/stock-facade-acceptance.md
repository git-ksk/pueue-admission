# Proposed dedicated hosted stock-facade acceptance

This is a **test-only proposal**, not an enabled workflow or a native test
result. Keep the existing private manager and compatible-package native gates
unchanged. Its historical 15-second stock-facade wall target does not set
the current v0.1.6 R6 protected producer budget. This additional gate is
motivated by the distinction between a manager CLI fixture and the stock
public HOME facade.

## Required dedicated runner

Use a **fresh GitHub-hosted `macos-15` ARM64 job**, not self-hosted, not a user
Mac, and not a shared or reused runner. Set up exact Homebrew CPython 3.14,
Pueue 4.0.5, the pinned encryption wheelhouse and the exact official previous
release using the existing `compatible-package` job's pinned preparation
steps. The candidate archive must be built from the exact clean checked-out
commit. The proposed job should start with a read-only checkout (no persisted
credentials) and execute only this disposable fixture after the pinned setup,
not any previous job that may have installed a login facade. Use the existing
public download URLs and checksum pins; do not access real services, credentials,
SDKs or owner queues.

The script admits only standard hosted runner metadata, Darwin/ARM64,
non-root equal UID/EUID, actual passwd account `runner` with registered
canonical `/Users/runner` HOME, and canonical runner-owned temp/checkout paths.
This is defense-in-depth configuration checking, **not an attestation of hosting
provider identity**; do not fabricate those environment variables or use
the script locally. Existing product state, selector or shim links must be
absent. Existing safe general-purpose parent directories are left alone.
If any preflight fails, the test fails closed; do not modify the existing
HOME or rerun with weaker checks.

After exact preparation in a dedicated job, the planned command is:

```bash
"$py" -I -B tools/native-pueue-stock-facade.py \
  --pueue "$lab/pueue" --pueued "$lab/pueued" \
  --old-artifact "$lab/old.zip" --old-sha256 "$old_sha" --old-revision "$old" \
  --artifact "$lab/new.zip" --sha256 "$new_sha" --revision "$new"
```

Use the existing exact previous-release pin (v0.1.5 at
`b4f31e766b2e3d7ee99da8ce7de1bb25cd0a4730`). The script checks both native
binary hashes, old archive hash, archive source members against the exact
Git source revisions, and current clean HEAD. The setup step must use
the pinned official wheelhouse, not ambient Python dependencies. Set an
explicit bounded CI job timeout (at least the existing compatible-package
50-minute budget for genuine old history seeding plus route checks).
Do not add this job to required checks or start it until independently reviewed
and authorized.

## Actual test obligations

- Old isolated manager/private Pueue daemon, genuine 103 old native rows (one
  keyed terminal, 102 actual direct rows including two genuine dependency
  failures), real installed-package receipt and no logical aging. Exact
  unchanged old rows/custody/index and same daemon through migration.
- Create only owned one-run selector, legacy-empty proof, shims and uniquely
  named plist fixtures. Real registered login HOME, stock login route and
  installed worker. The sole mock in migration is the existing actor-loaded
  reporting oracle: no launchctl bootstrap, bootout or real timers. Real
  history observation and borrowed locks through CLOSED→schema2 ACTIVE;
  public shim while CLOSED denies new work. Validate repinned shims.
- True login-bin public facade for unkeyed deploy first, then each of six
  ordinary keyed classes, with independent exact group and pre/post peer proof;
  actual worker runs one tiny synthetic program. That program checks actual
  registered HOME, exact cwd/argv and allowlisted environment byte digest,
  unlisted synthetic env omitted, native worker group/ID and actual one marker.
  Terminal success includes real native Done, payload exit observation 0 and
  NO_FENCE. Keyed replay before and after terminal returns the same receipt
  and mismatched argv denies. Bounded exact synthetic shadow registry/index,
  custody, marker/journal/lease evidence remains unchanged during same-ID recall
  and mismatch. No direct deploy replay. Measure **outer
  stock-facade wall time** (<15 seconds intake, <8 seconds dispatch), not
  inferred helper timing. These single per-route measurements do not establish
  repeated latency headroom or the N200 gate.
- Current stock facade deliberately excludes specialized review-profile,
  CloudRef, parallel, caller-selected payload HOME, keyed deploy and other
  unkeyed ordinary classes. Verify supported fixed denial and unchanged
  native rows and durable fingerprints, fixed denial (not generic rc75), then
  valid public Guard/status/known terminal receipt. All six non-deploy unkeyed
  ordinary classes are negative facade cases. Do not claim manager-level
  special-route support at this boundary.
- No real Apple/GCP/other operations. At-rest fixture canary scan. Stop only
  the own isolated daemon and remove only own exact matching newly created
  paths on verified success; preserve preexisting general directories. Actual
  unique actor labels must be observed absent before creation and after stop
  without launchd mutation; unknown diagnostics HOLD. Verify exact plist inode
  and post-switch repin through actor-file proof, daemon reap and no open refs
  in exact own paths before deletion.
  If a stage is uncertain, no replay, stop only the own daemon handle and leave
  fixture bytes to disposable-runner teardown rather than deleting possible
  active references. Failed/canceled infrastructure runs are not PASS.

## Evidence status

The lightweight `tools/test_stock_facade_guard.py` covers synthetic guard
refusals and filesystem ownership cleanup without running a daemon; it may
run on Linux in an isolated temporary directory. The actual executable
`tools/native-pueue-stock-facade.py` is **NOT RUN** until an authorized fresh
hosted Darwin job. In particular, do not infer real HOME, stock outer-wall
timings, native run and receipt results or host adoption merely from source
review, the guard tests, or earlier private-manager native acceptance.
