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
