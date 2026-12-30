#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_lxd.bats — lib/checks/runtimes/lxd.sh

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/findings"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    : > "$FINDINGS_FILE"
    # shellcheck disable=SC1090
    for f in output utils checks/runtimes/lxd; do source "$ANZEN_DIR/lib/$f.sh"; done
}

@test "lxd: privileged and nesting set by a profile are found" {
    lxc() { case "$*" in list*) echo web,RUNNING ;; "config get --expanded web security."*) echo true ;; esac; }
    _lxd_checks > /dev/null || true
    grep -q $'^FAIL\t.*Privileged container: web' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*Nesting enabled: web' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"      # a client without --expanded
    lxc() { case "$*" in list*) echo web,RUNNING ;; *--expanded*) return 1 ;; "config get web security.privileged") echo true ;; esac; }
    _lxd_checks > /dev/null || true
    grep -q $'^FAIL\t.*Privileged container: web' "$FINDINGS_FILE"
}

@test "lxc: an unconfined profile or a comment is not AppArmor, nor an ID mapping" {
    [ -f /.dockerenv ] && [ "$EUID" -eq 0 ] && [ ! -e /var/lib/lxc ] || skip "only in a container"
    lxc-ls() { echo "a b c"; }
    mkdir -p /var/lib/lxc/{a,b,c}
    printf 'lxc.apparmor.profile = generated\nlxc.apparmor.profile = unconfined\n#lxc.idmap = u 0 100000 65536\n' > /var/lib/lxc/a/config
    printf '# lxc.apparmor.profile = generated\n' > /var/lib/lxc/b/config
    printf 'lxc.apparmor.profile = generated\nlxc.idmap = u 0 100000 65536\n' > /var/lib/lxc/c/config
    _lxc_checks > /dev/null || true
    rm -r /var/lib/lxc
    [ "$(grep -c $'^WARN\t.*No AppArmor profile: [ab]' "$FINDINGS_FILE")" -eq 2 ]
    [ "$(grep -c $'^WARN\t.*No UID/GID mapping (unprivileged): [ab]' "$FINDINGS_FILE")" -eq 2 ]
    grep -q $'^OK\t.*AppArmor profile set: c' "$FINDINGS_FILE"
    grep -q $'^OK\t.*mapping configured: c' "$FINDINGS_FILE"
}
