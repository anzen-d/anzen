#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_compiler.bats — interpreters in temp locations

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/utils.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/compiler.sh"
    T="$BATS_TEST_TMPDIR"
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

@test "compiler: only executable interpreters in temp locations are reported" {
    mkdir -p "$T/tmp/node_modules/data"
    touch "$T/tmp/node_modules/data/ruby.js" "$T/tmp/python3"
    chmod 644 "$T/tmp/node_modules/data/ruby.js"
    chmod 755 "$T/tmp/python3"
    # The temp walk runs the real find on the test directory; the other walks find nothing
    # shellcheck disable=SC2329
    find() {
        [ "$1" = /tmp ] || return 0
        shift 3; command find "$T/tmp" "$@"
    }
    run_compiler_check > /dev/null
    grep -q "^WARN	Compilers & Dev Tools	Interpreter in unusual location: $T/tmp/python3	" "$FINDINGS_FILE"
    [ "$(grep -c "ruby.js" "$FINDINGS_FILE")" -eq 0 ]
}
