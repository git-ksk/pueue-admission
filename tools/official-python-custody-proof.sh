#!/bin/bash
# Explicit, bounded, disposable GitHub-hosted proof. Do not run on a user Mac.
# No Keychain, signing, real keys, or installed resource service operations.
set -euo pipefail
umask 077
readonly proof_ref=refs/heads/spike/official-python-custody-proof
readonly proof_repo=git-ksk/pueue-admission
# Defense-in-depth against accidental local invocation, not host attestation.
# The workflow additionally fixes the standard GitHub-hosted runner.
if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ${GITHUB_EVENT_NAME:-} != workflow_dispatch || ${GITHUB_REPOSITORY:-} != "$proof_repo" ||
      ${GITHUB_REF:-} != "$proof_ref" || ${GITHUB_RUN_ATTEMPT:-} != 1 ||
      ${RUNNER_OS:-} != macOS || ${RUNNER_ARCH:-} != ARM64 ||
      $(uname -s) != Darwin || $(uname -m) != arm64 || $(id -u) = 0 ||
      $(id -un) != runner || ${HOME:-} != /Users/runner ||
      ${RUNNER_TEMP:-} != /Users/runner/work/_temp ]]; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD runner-guard'
    exit 75
fi
readonly framework=/Library/Frameworks/Python.framework/Versions/3.14
readonly app="$framework/Resources/Python.app"
readonly runtime="$app/Contents/MacOS/Python"
readonly wrapper="$framework/bin/python3.14"
readonly library="$framework/Python"
# Existing canonical framework ONLY; never install/replace/re-sign it.
if [[ ! -d "$framework" || -L "$framework" ]]; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD framework-missing-or-link'
    exit 75
fi
cd "$(dirname "$0")/.."
test "$(git rev-parse HEAD)" = "${GITHUB_SHA:?}"
test -z "$(git status --porcelain)"
readonly script="$PWD/tools/custody-launcher-client-fixture.py"
lab=$(mktemp -d "$RUNNER_TEMP/pueue-official-python.XXXXXXXX")
trap 'rm -rf -- "$lab"' EXIT
# Fixed verified origin and digest. No downloaded executable is run until
# both the published digest and exact trusted installer signer are checked.
readonly url=https://www.python.org/ftp/python/3.14.11/python-3.14.11-macos11.pkg
readonly pkg_sha=ce89b7aaf6567e80fb08ff2e99626c5779ebf40cba81bcae477060a4b7eefbf9
if ! /usr/bin/curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --connect-timeout 10 --max-time 120 --output "$lab/python.pkg" "$url" >"$lab/download.log" 2>&1; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD download';exit 75
fi
if [[ $(/usr/bin/stat -f %z "$lab/python.pkg") != 75179000 ||
      $(/usr/bin/shasum -a 256 "$lab/python.pkg" | /usr/bin/awk '{print $1}') != "$pkg_sha" ]]; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD package-digest';exit 75
fi
if ! /usr/sbin/pkgutil --check-signature "$lab/python.pkg" >"$lab/signature.txt" 2>&1; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD package-signature';exit 75
fi
if ! /usr/bin/grep -Eq '^[[:space:]]*Status: signed by a developer certificate issued by Apple for distribution$' "$lab/signature.txt" ||
    ! /usr/bin/grep -Eq '^[[:space:]]*1\. Developer ID Installer: Python Software Foundation \(BMM5U3QVKW\)$' "$lab/signature.txt"; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD package-signer';exit 75
fi
printf '%s\n' 'OFFICIAL_PYTHON_PACKAGE_VERIFIED'
# Expand the verified official archive only for comparison. Never run
# installer or a package script; never replace the runner's existing Python.
if ! /usr/sbin/pkgutil --expand-full "$lab/python.pkg" "$lab/reference" >"$lab/expand.log" 2>&1; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD reference-expand';exit 75
fi
readonly ref="$lab/reference/Python_Framework.pkg/Payload/Versions/3.14"
[[ -d "$ref" && ! -L "$ref" ]] || { printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD reference-layout';exit 75; }
printf '%s\n' 'OFFICIAL_PYTHON_REFERENCE_EXPANDED'
# Both runtime images and the linked framework are pinned to the exact
# bytes measured in the independently verified official pkg. Validate the
# enclosing bundle resources as well as the executable itself.
readonly runtime_sha=347af6200c4d47141aa9867a9ea11e3d523ab2f5bf1c415f427784a15d5ce7ca
readonly wrapper_sha=f59f1c4e5c6fc06b8a9e41a772605852cbad8ddfce0efb630c6c4487520e57e2
readonly library_sha=06be2ba38952689233f9ff6f51918fa238f349d813830a2f89099bfe93573b19
readonly authority='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = BMM5U3QVKW'
verify_code() {
    local code=$1 ident=$2
    /usr/bin/codesign --verify --strict --all-architectures -R="identifier \"$ident\" and $authority" "$code" >"$lab/code.log" 2>&1 &&
    /usr/bin/codesign -d --verbose=4 "$code" >"$lab/code-display.log" 2>&1 &&
    /usr/bin/grep -Fxq 'TeamIdentifier=BMM5U3QVKW' "$lab/code-display.log"
}
verify_hash() {
    [[ -f $1 && ! -L $1 &&
       $(/usr/bin/stat -f %u "$1") = 0 &&
       $(/usr/bin/shasum -a 256 "$1" | /usr/bin/awk '{print $1}') = "$2" ]]
}
# Enclosing bundle seal plus all executable/library hashes must match
# the authenticated package reference. Whole app signature also binds
# sealed resources, unlike comparing its pathname or bundle ID alone.
readonly ref_app="$ref/Resources/Python.app"
readonly ref_runtime="$ref_app/Contents/MacOS/Python"
readonly ref_wrapper="$ref/bin/python3.14"
readonly ref_library="$ref/Python"
if ! verify_hash "$runtime" "$runtime_sha" ||
   ! verify_hash "$wrapper" "$wrapper_sha" ||
   ! verify_hash "$library" "$library_sha" ||
   [[ $(/usr/bin/shasum -a 256 "$ref_runtime" | /usr/bin/awk '{print $1}') != "$runtime_sha" ]] ||
   [[ $(/usr/bin/shasum -a 256 "$ref_wrapper" | /usr/bin/awk '{print $1}') != "$wrapper_sha" ]] ||
   [[ $(/usr/bin/shasum -a 256 "$ref_library" | /usr/bin/awk '{print $1}') != "$library_sha" ]] ||
   ! /usr/bin/cmp -s "$app/Contents/_CodeSignature/CodeResources" "$ref_app/Contents/_CodeSignature/CodeResources" ||
   ! /usr/bin/cmp -s "$app/Contents/Info.plist" "$ref_app/Contents/Info.plist" ||
   ! verify_code "$app" org.python.python ||
   ! verify_code "$runtime" org.python.python ||
   ! verify_code "$wrapper" python3 ||
   ! verify_code "$library" org.python.python ||
   ! verify_code "$ref_app" org.python.python ||
   ! verify_code "$ref_runtime" org.python.python ||
   ! verify_code "$ref_wrapper" python3 ||
   ! verify_code "$ref_library" org.python.python; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD existing-code';exit 75
fi
# Compare the existing root-owned import tree against archive bytes BEFORE
# starting official Python. Site-packages is disabled by -S; a separate
# empty pycache_prefix and -B exclude installed bytecode caches.
mkdir -m 700 "$lab/pycache"
if ! /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -B -S tools/official-python-reference-closure.py "$framework" "$ref" >"$lab/closure.log" 2>&1; then
    case "$(cat "$lab/closure.log")" in
      'OFFICIAL_PYTHON_CLOSURE_HOLD path'|'OFFICIAL_PYTHON_CLOSURE_HOLD mode'|\
      'OFFICIAL_PYTHON_CLOSURE_HOLD inventory'|'OFFICIAL_PYTHON_CLOSURE_HOLD digest'|\
      'OFFICIAL_PYTHON_CLOSURE_HOLD link'|'OFFICIAL_PYTHON_CLOSURE_HOLD bounds') cat "$lab/closure.log";;
      *) printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD reference-closure';;
    esac
    exit 75
fi
printf '%s\n' 'OFFICIAL_PYTHON_REFERENCE_CLOSURE_PASS'
# A checkout may have group-write bits; the fixed fixture itself remains
# owner-only without weakening system-runtime checks. Read exact Git blob.
git show "${GITHUB_SHA}:tools/custody-launcher-client-fixture.py" > "$lab/client.py"
cmp -s "$script" "$lab/client.py" || { printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD fixture-blob';exit 75; }
chmod 400 "$lab/client.py"
printf '%s\n' 'OFFICIAL_PYTHON_STATIC_SIGNATURES_PASS four'
# The fixed verified wrapper may exec the exact verified framework app.
# Obtain the actual kernel image under this official CPython and require
# one of the two explicitly pinned signed images, not a basename match.
if ! /usr/bin/env -i PATH=/usr/bin:/bin "$wrapper" -I -B -S -X "pycache_prefix=$lab/pycache" - "$lab/launch-pins.h" "$lab/client.py" "$ref" "$lab/pycache" >"$lab/pins.log" 2>&1 <<'PY'
import ctypes, hashlib, json, os, platform, runpy, sys, sysconfig
from pathlib import Path
base=Path("/Library/Frameworks/Python.framework/Versions/3.14")
wrapper=base/"bin/python3.14"
expected={
    wrapper:"f59f1c4e5c6fc06b8a9e41a772605852cbad8ddfce0efb630c6c4487520e57e2",
    base/"Resources/Python.app/Contents/MacOS/Python":"347af6200c4d47141aa9867a9ea11e3d523ab2f5bf1c415f427784a15d5ce7ca",
}
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
assert sys.version_info[:3]==(3,14,11) and platform.machine()=="arm64"
assert platform.python_implementation()=="CPython" and not sysconfig.get_config_var("Py_GIL_DISABLED")
assert Path(sys.executable).resolve(strict=True)==wrapper
image=ctypes.create_string_buffer(4096)
probe=ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
assert probe(os.getpid(),image,len(image))>0
actual=Path(os.fsdecode(image.value)).resolve(strict=True)
assert actual in expected and all(digest(p)==h for p,h in expected.items())
script=Path(sys.argv[2]).resolve(strict=True)
ref=Path(sys.argv[3]).resolve(strict=True)
cache=Path(sys.argv[4]).resolve(strict=True)
assert sys.pycache_prefix==str(cache) and not list(cache.iterdir())
client=runpy.run_path(str(script),run_name="__fixture_audit__")
client["verify_loaded_images"](ref)
with Path(sys.argv[1]).open("x",encoding="ascii") as out:
    for name,value in (("PYTHON",wrapper),("RUNTIME",actual),("SCRIPT",script)):
        out.write("#define FIXTURE_"+name+" "+json.dumps(str(value),ensure_ascii=True)+"\n")
        out.write("#define FIXTURE_"+name+"_SHA "+json.dumps(digest(value))+"\n")
    out.write("#define FIXTURE_REFERENCE "+json.dumps(str(ref))+"\n")
    out.write("#define FIXTURE_PYCACHE "+json.dumps(str(cache))+"\n")
print("inner" if actual!=wrapper else "outer")
PY
then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD actual-image-or-runtime';exit 75
fi
case "$(cat "$lab/pins.log")" in inner) printf '%s\n' 'OFFICIAL_PYTHON_ACTUAL_IMAGE inner';;
    outer) printf '%s\n' 'OFFICIAL_PYTHON_ACTUAL_IMAGE outer';;
    *) printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD actual-image-output';exit 75;;
esac
# Use the same audited source-only fixture as the prior managed focused test.
# It has no Keychain API or key transport; only a fixed synthetic challenge.
if ! /usr/bin/cc -Wall -Wextra -Werror -Wno-deprecated-declarations -std=c11 \
    -DPUEUE_FIXTURE_PINS='"launch-pins.h"' -I "$lab" native/test-custody-launcher.c \
    -framework CoreFoundation -framework Security -lbsm -o "$lab/launcher" >"$lab/compile.log" 2>&1; then
    printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD compile';exit 75
fi
launch_rc=0; "$lab/launcher" >"$lab/launch.log" 2>&1 || launch_rc=$?
if [[ $launch_rc != 0 || $(cat "$lab/launch.log") != NATIVE_FIXED_LAUNCH_FIXTURE_PASS ]]; then
    # Allowlisted categorical evidence only. Never print raw compiler/OS,
    # installer or child output.
    case "$(cat "$lab/launch.log")" in
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD initial-pins identity'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD static-code'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD static-requirement'|\
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD listen'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD spawn'|\
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-birth'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-connect'|\
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD peer-attestation'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-challenge'|\
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-reap'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-argument-hold'|\
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-environment-hold'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-socket-hold'|\
      'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD child-response-hold'|'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD loaded-image-or-fd-hold') cat "$lab/launch.log";;
      *) if /usr/bin/grep -Exq 'NATIVE_FIXED_LAUNCH_FIXTURE_HOLD initial-pins (launcher|runtime|script)-(open|file|owner|mode|read|inode|hash)' "$lab/launch.log" && [[ $(wc -l < "$lab/launch.log") -eq 1 ]]; then
          cat "$lab/launch.log"
         else printf '%s\n' 'OFFICIAL_PYTHON_PROOF_HOLD synthetic-launch';fi;;
    esac
    exit 75
fi
printf '%s\n' 'NATIVE_FIXED_LAUNCH_FIXTURE_PASS'
printf '%s\n' 'OFFICIAL_PYTHON_SYNTHETIC_PEER_PROOF_PASS'
