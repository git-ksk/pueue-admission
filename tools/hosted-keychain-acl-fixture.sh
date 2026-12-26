#!/bin/bash
# Mutating mode is intended only for the disposable GitHub-hosted job.
set -euo pipefail
umask 077
exec 3>&1 4>&2
exec >/dev/null 2>&1
lab=""
stage=runner
safe_success=false
finish() {
  rc=$?
  trap - EXIT
  set +e
  if [[ -n "$lab" ]] && ! rm -rf -- "$lab"; then
    stage=cleanup
    rc=70
  fi
  if [[ $rc == 0 && $safe_success == true ]]; then
    printf '%s\n' 'HOSTED_ACL_PASS: OS A/B/C identity and path replacement, ACL rejection, rotation, lock, revoke and metadata restored' >&3
    exit 0
  fi
  printf 'HOSTED_ACL_HOLD: %s\n' "$stage" >&4
  exit 70
}
trap finish EXIT
# Nonmutating test seam: exercise precisely the same shell failure handler.
if [[ $# == 1 && $1 == --diagnostic-test ]]; then
  stage=diagnostic-test
  /bin/cat /nonexistent/pueue-fixture-path-not-for-public-output
  exit 70
fi
if [[ $# != 0 || ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ${RUNNER_OS:-} != macOS || ${RUNNER_ARCH:-} != ARM64 ||
      $(uname -m) != arm64 || $(id -un) != runner || $(id -u) == 0 ||
      -z ${RUNNER_TEMP:-} ]]; then
  exit 70
fi
stage=setup
cd "$(dirname "$0")/.."
repo=$(pwd -P)
lab=$(mktemp -d "$(cd "$RUNNER_TEMP" && pwd -P)/pueue-kc-ci.XXXXXXXX")
exec >"$lab/gate.log" 2>&1
stage=compile
for variant in 1 2 3; do
  case "$variant" in
    1) role=A; identifier=A ;;
    2) role=B; identifier=A ;;
    3) role=C; identifier=C ;;
  esac
  stage=compile
  /usr/bin/cc -std=c11 -Wall -Wextra -Werror -Wno-deprecated-declarations \
    -DFIXTURE_VARIANT="$variant" "$repo/native/test-hosted-keychain-acl.c" \
    -framework Security -framework CoreFoundation -o "$lab/$role"
  stage=adhoc-sign
  /usr/bin/codesign --force --sign - --identifier "invalid.pueueadmission.fixture.$identifier" "$lab/$role"
  /usr/bin/codesign --verify --strict "$lab/$role"
  /usr/bin/codesign -d -r- --verbose=4 "$lab/$role" >"$lab/requirement-$role" 2>&1
done
stage=identity
# A and B deliberately share the identifier; A/B/C must have distinct exact
# designated requirements and CDHashes, and all signatures are ad hoc.
python3 -I -B - "$lab" <<'PY'
from pathlib import Path
import hashlib, re, sys
root = Path(sys.argv[1])
reqs, hashes, digests = set(), set(), set()
for role, identifier in (("A","A"),("B","A"),("C","C")):
    text = (root / f"requirement-{role}").read_text(encoding="utf-8")
    assert re.findall(r"(?m)^Identifier=(.+)$",text) == [f"invalid.pueueadmission.fixture.{identifier}"]
    assert re.findall(r"(?m)^Signature=(.+)$",text) == ["adhoc"]
    req = re.findall(r"(?m)^(?:#\s*)?designated\s*=>\s*(.+)$",text)
    cdh = re.findall(r"(?m)^CDHash=([a-fA-F0-9]{40})$",text)
    assert len(req)==len(cdh)==1 and "cdhash" in req[0].lower()
    reqs.add(req[0]); hashes.add(cdh[0].lower())
    digests.add(hashlib.sha256((root / role).read_bytes()).hexdigest())
assert len(reqs)==len(hashes)==len(digests)==3
PY
cp "$lab/B" "$lab/B.stage"
cmp "$lab/B" "$lab/B.stage"
stage=native
# Monitor private pipes from only the disposable process group. On failure
# forward one structured categorical result produced by the monitor, never
# raw subprocess output. It is printed only after matching the fixed grammar.
if ! python3 -I -B "$repo/tools/monitor_hosted_acl_fixture.py" "$lab" >"$lab/native-result"; then
  detail=""
  IFS= read -r detail < "$lab/native-result" || true
  if [[ "$detail" =~ ^HOSTED_ACL_DIAG\ (launch-error|idle-timeout|total-timeout|output-limit|native-error|monitor-error)\ start=([a-z.-]+)\ ok=([a-z.-]+)\ stage=([A-Za-z.-]+)\ session=([a-z.-]+)\ cleanup=unconfirmed$ ]]; then
    printf '%s\n' "$detail" >&4
  fi
  exit 70
fi
safe_success=true
