#!/bin/sh
set -eu
cd "$(dirname "$0")"
TEST_HOME=$(mktemp -d "${TMPDIR:-/tmp}/pueue-admission-tests.XXXXXXXX")
trap 'rm -rf -- "$TEST_HOME"' EXIT HUP INT TERM
mkdir -p "$TEST_HOME/.local/bin" "$TEST_HOME/.local/state" "$TEST_HOME/Library/Logs"
HOME="$TEST_HOME" python3 -B -m unittest discover -s . -p 'test_*.py' -v
