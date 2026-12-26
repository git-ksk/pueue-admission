#!/bin/sh
# The ordinary package is unchanged. Run only native and synthetic custody
# boundaries; no actual Keychain query/add, installed service or credentials.
set -eu
cd "$(dirname "$0")"
test "$(uname -s)" = Darwin
test "$(id -u)" -ne 0
umask 077
lab=$(mktemp -d "${TMPDIR:-/tmp}/pueue-login-source.XXXXXXXX")
trap 'rm -rf -- "$lab"' EXIT HUP INT TERM
# Compile as a separate mandatory suite, never enable any production adapter.
cc=/usr/bin/cc
"$cc" -Wall -Wextra -Werror -std=c11 native/resource-custody.c -o "$lab/resource-custody"
for verb in init rotate retire status; do
    rc=0
    "$lab/resource-custody" "$verb" >"$lab/out" 2>&1 || rc=$?
    test "$rc" -eq 75 && test ! -s "$lab/out"
done
"$cc" -Wall -Wextra -Werror -Wno-deprecated-declarations -std=c11 \
    native/test-login-keychain-contract.c -framework CoreFoundation -framework Security -o "$lab/item-contract"
"$lab/item-contract"
"$cc" -Wall -Wextra -Werror -Wno-deprecated-declarations -std=c11 \
    native/test-custody-broker.c -lbsm -o "$lab/broker"
# Compile-only SDK check of the unchanged fail-closed actual reader.
printf '#define PUEUE_CUSTODY_OWNER_UID %sU\n' "$(id -u)" >"$lab/hold-pins.h"
cat >>"$lab/hold-pins.h" <<'PINS'
#define PUEUE_CUSTODY_DEPLOYMENT {1}
#define PUEUE_CUSTODY_KEYCHAIN_PATH "/nonexistent/pueue-custody-not-authorized"
#define PUEUE_CUSTODY_HOST_REQUIREMENT "never"
#define PUEUE_CUSTODY_HELPER_REQUIREMENT "never"
PINS
"$cc" -Wall -Wextra -Werror -Wno-deprecated-declarations -std=c11 \
    -DPUEUE_CUSTODY_ACTIVATION_HEADER='"hold-pins.h"' -I "$lab" native/keychain-custody.c \
    -framework CoreFoundation -framework Security -lbsm -o "$lab/reader-held"
# Compile/execute only the hard-held SDK init entrypoint. Untrusted pins
# cannot authorize any operation, including when they name plausible values.
"$cc" -Wall -Wextra -Werror -Wno-deprecated-declarations -std=c11 \
    -DPUEUE_LOGIN_ENROLLMENT_HEADER='"hold-pins.h"' -I "$lab" native/resource-custody.c \
    -framework CoreFoundation -framework Security -o "$lab/enroll-held"
rc=0; "$lab/enroll-held" init >"$lab/out" 2>&1 || rc=$?
test "$rc" -eq 75 && test ! -s "$lab/out"
# Pin exact local interpreter and *one* fixed owner-only fixture script at
# build time; group-writable checkout modes cannot relax the runtime gate.
cp "$PWD/tools/custody-launcher-client-fixture.py" "$lab/client.py"
cmp "$PWD/tools/custody-launcher-client-fixture.py" "$lab/client.py"
chmod 400 "$lab/client.py"
python3 -I -B - "$lab/launch-pins.h" "$lab/client.py" <<'PY'
import ctypes,hashlib,json,os,sys
from pathlib import Path
python=Path(sys.executable).resolve(strict=True)
# Homebrew's executable can exec the framework's actual interpreter image.
# Pin both rather than authorizing a second executable by its basename/path.
image=ctypes.create_string_buffer(4096)
probe=ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
if probe(os.getpid(),image,len(image))<=0:raise SystemExit("runtime image unavailable")
runtime=Path(os.fsdecode(image.value)).resolve(strict=True)
script=Path(sys.argv[2]).resolve(strict=True)
with Path(sys.argv[1]).open("x",encoding="ascii") as f:
    for name,path in (("PYTHON",python),("RUNTIME",runtime),("SCRIPT",script)):
        f.write("#define FIXTURE_"+name+" "+json.dumps(str(path),ensure_ascii=True)+"\n")
        f.write("#define FIXTURE_"+name+"_SHA "+json.dumps(hashlib.sha256(path.read_bytes()).hexdigest())+"\n")
PY
"$cc" -Wall -Wextra -Werror -Wno-deprecated-declarations -std=c11 \
    -DPUEUE_FIXTURE_PINS='"launch-pins.h"' -I "$lab" native/test-custody-launcher.c \
    -framework CoreFoundation -framework Security -lbsm -o "$lab/launcher"
launch_rc=0
"$lab/launcher" || launch_rc=$?
printf '%s\n' 'LOGIN_CUSTODY_SOURCE_COMPILE_PASS'
if [ "$#" -ne 2 ]; then
    printf '%s\n' 'Native custody wire suite requires explicit isolated Pueue and daemon binaries.' >&2
    exit 1
fi
wire_rc=0
python3 -B tools/native-pueue-login-custody-wire.py --pueue "$1" --pueued "$2" --broker "$lab/broker" || wire_rc=$?
test "$launch_rc" -eq 0 && test "$wire_rc" -eq 0
