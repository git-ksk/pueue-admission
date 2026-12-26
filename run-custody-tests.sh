#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' 'Custody checks must run as an unprivileged user.' >&2
    exit 1
fi
if ! python3 -I -B -c 'import importlib.util, sys; sys.exit(importlib.util.find_spec("cryptography") is None)'; then
    printf '%s\n' 'Custody checks require cryptography in the isolated test environment.' >&2
    exit 1
fi
test_home=$(mktemp -d "${TMPDIR:-/tmp}/pueue-custody-tests.XXXXXXXX")
trap 'rm -rf -- "$test_home"' EXIT HUP INT TERM
mkdir -m 700 -p "$test_home/.local/bin" "$test_home/.local/state" "$test_home/Library/Logs"
# All source-only custody/envelope/entry/dispatch/output regressions.
# tools/ is not a package discovered by the separate root suite.
HOME="$test_home" PYTHONPATH="$PWD:$PWD/tools" \
    python3 -B -m unittest discover -s tools -p 'test_*.py' -v
# Pinned production helper compile-only; no Keychain API call or signing.
# The unpinned helper must remain inert.
cat > "$test_home/direct-pins.h" <<'PINS'
#define PUEUE_DIRECT_OWNER_UID 501
#define PUEUE_DIRECT_DEPLOYMENT {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}
#define PUEUE_DIRECT_KEYCHAIN_PATH "/synthetic/custody/queue.keychain-db"
#define PUEUE_DIRECT_LOCK_PATH "/synthetic/custody/operations.lock"
PINS
/usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror \
    native/keychain-direct.c -o "$test_home/direct-disabled-test"
disabled_rc=0
"$test_home/direct-disabled-test" >"$test_home/direct-disabled-output" 2>&1 || disabled_rc=$?
test "$disabled_rc" -eq 75
test ! -s "$test_home/direct-disabled-output"
printf '%s\n' 'DIRECT_UNPINNED_HELPER_PASS'
if [ "$(uname -s)" = Darwin ]; then
    /usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror -Wno-deprecated-declarations \
        -DPUEUE_DIRECT_CUSTODY_HEADER='"'"$test_home/direct-pins.h"'"' \
        -fsyntax-only native/keychain-direct.c
    printf '%s\n' 'DIRECT_PINNED_SOURCE_COMPILE_PASS'
fi
/usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror \
    native/test-keychain-custody-wire.c -o "$test_home/custody-wire-test"
"$test_home/custody-wire-test"
/usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror \
    native/keychain-custody.c -o "$test_home/custody-disabled-test"
disabled_rc=0
"$test_home/custody-disabled-test" >"$test_home/custody-disabled-output" 2>&1 || disabled_rc=$?
test "$disabled_rc" -eq 75
test ! -s "$test_home/custody-disabled-output"
printf '%s\n' 'CUSTODY_DISABLED_HELPER_PASS'
/usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror \
    -DPUEUE_EXPECTED_TEAM_ID=FIXTURE001 -DPUEUE_EXPECTED_UID=501 \
    -DPUEUE_EXPECTED_PROFILE=fixture -DPUEUE_ENABLE_KEYCHAIN=1 \
    native/dpk-custody-wrapper.c -o "$test_home/dpk-disabled-test"
disabled_rc=0
"$test_home/dpk-disabled-test" >"$test_home/dpk-disabled-output" 2>&1 || disabled_rc=$?
test "$disabled_rc" -eq 75
test ! -s "$test_home/dpk-disabled-output"
printf '%s\n' 'DPK_WRAPPER_DISABLED_PASS'
if [ "$(uname -s)" = Darwin ]; then
    /usr/bin/cc -std=c11 -pedantic -Wall -Wextra -Werror -Wno-deprecated-declarations \
        -DPUEUE_DPK_QUERY_FIXTURE native/dpk-custody-wrapper.c \
        -framework CoreFoundation -framework Security -o "$test_home/dpk-flags-test"
    "$test_home/dpk-flags-test"
else
    printf '%s\n' 'DPK query dictionary check requires macOS; ordinary wrapper is still held.'
fi
