#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_system.bats — running kernel against the newest installed one

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true OFFLINE=true OS_FAMILY=debian
    ANZEN_BOOT_DIR="$BATS_TEST_TMPDIR/boot"
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET OFFLINE OS_FAMILY ANZEN_BOOT_DIR
    mkdir -p "$ANZEN_BOOT_DIR"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/utils.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/system.sh"
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

_kernels() { local k; for k in "$@"; do touch "$ANZEN_BOOT_DIR/vmlinuz-$k"; done; }

# shellcheck disable=SC2329
_running() { eval "uname() { if [ \"\$1\" = -r ]; then echo '$1'; else command uname \"\$@\"; fi; }"; }

@test "system: Ubuntu host on its newest kernel is current" {
    _kernels 6.8.0-149-generic 6.8.0-151-generic 6.8.0-155-generic
    _running 6.8.0-155-generic
    run_system_check > /dev/null
    grep -q "^OK	System Information	Running kernel is current	" "$FINDINGS_FILE"
    ! grep -q "differs from latest installed" "$FINDINGS_FILE"
}

@test "system: Proxmox host on an older kernel needs a reboot" {
    _kernels 6.8.12-8-pve 6.8.12-18-pve 7.0.14-14-pve 7.0.14-32-pve
    _running 7.0.14-14-pve
    run_system_check > /dev/null
    grep -q "^WARN	System Information	Running kernel (7.0.14-14-pve) differs from latest installed — reboot needed	" "$FINDINGS_FILE"
}

@test "system: Debian host, numeric sort picks 6.1.0-28 over 6.1.0-9" {
    _kernels 6.1.0-9-amd64 6.1.0-28-amd64
    _running 6.1.0-28-amd64
    run_system_check > /dev/null
    grep -q "^OK	System Information	Running kernel is current	" "$FINDINGS_FILE"
}

@test "system: no kernel in /boot (container) gives no reboot warning" {
    _running 6.8.0-155-generic
    run_system_check > /dev/null
    ! grep -q "differs from latest installed" "$FINDINGS_FILE"
}
