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
HOME="$test_home" python3 -B -m unittest tools.test_keychain_custody -v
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
