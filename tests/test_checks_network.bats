#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_network.bats — rpcbind finding of lib/checks/network.sh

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
    source "$ANZEN_DIR/lib/checks/network.sh"
    _svc_public_tcp() { [ "$1" = 111 ]; }
    ss() { :; }
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

@test "network: exposed rpcbind is disabled with its socket, but kept on a host with an NFS mount" {
    findmnt() { :; }
    run_network_check > /dev/null
    grep -q "^WARN	.*RPC portmapper (111) exposed.*disable --now rpcbind.socket rpcbind.service" "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    findmnt() { echo /mnt/nas; }
    run_network_check > /dev/null
    grep -q "^WARN	.*RPC portmapper (111) exposed.*	# NFS is mounted here" "$FINDINGS_FILE"
}
