#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_docker.bats — container checks against a stubbed docker CLI

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/runtimes/oci.sh"
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    # docker stub: one container; answers each inspect format by what it asks for
    cat > "$BATS_TEST_TMPDIR/bin/docker" <<'SH'
#!/bin/bash
case "$1" in
  ps) echo "c1 web" ;;
  inspect)
    case "$*" in
      *cap=*) [ -z "${NOCFG:-}" ] || exit 1; printf 'cap=CAP_SYS_ADMIN\npid=host\nipc=\nsec=seccomp=unconfined\nenv=PATH=/usr/bin\nenv=POSTGRES_PASSWORD=hunter2\nenv=DB_PASSWORD_FILE=/run/secrets/db\nenv=TOKENIZERS_PARALLELISM=false\nport=0.0.0.0 8080/tcp\nport=:: 8080/tcp\nport=127.0.0.1 9000/tcp\n' ;;
      *Privileged*) echo false ;;
      *Config.User*) echo "${CUSER:-app}" ;;
      *NetworkMode*) echo bridge ;;
      *Mounts*) echo "${MOUNTS:-}" ;;
      *Memory*) echo 268435456 ;;
    esac ;;
esac
SH
    # No ufw/firewalld/iptables on the test PATH
    printf '#!/bin/sh\nexit 1\n' > "$BATS_TEST_TMPDIR/bin/ufw"
    chmod +x "$BATS_TEST_TMPDIR/bin/docker" "$BATS_TEST_TMPDIR/bin/ufw"
    PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

@test "docker: capabilities, host PID, seccomp, env secrets (names only), published ports" {
    _oci_container_checks docker >/dev/null
    grep -q $'^FAIL\t.*web adds capabilities that allow escaping to the host: SYS_ADMIN' "$FINDINGS_FILE"
    grep -q $'^FAIL\t.*web shares the host PID namespace' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*web runs without a seccomp profile' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*Secrets in environment variables of web: POSTGRES_PASSWORD (readable' "$FINDINGS_FILE"
    ! grep -q 'hunter2\|TOKENIZERS\|DB_PASSWORD_FILE' "$FINDINGS_FILE" || false
    # Without an active host firewall: INFO, loopback-bound port not listed
    grep -q $'^INFO\t.*web publishes 8080/tcp on all interfaces' "$FINDINGS_FILE"
    ! grep -q '9000/tcp' "$FINDINGS_FILE"
}

@test "docker: cap_add NET_RAW is Docker's default, not flagged; Podman leaves it out, so it is" {
    sed -i 's/cap=CAP_SYS_ADMIN/cap=CAP_NET_RAW/' "$BATS_TEST_TMPDIR/bin/docker"
    _oci_container_checks docker >/dev/null
    ! grep -q 'adds powerful capabilities' "$FINDINGS_FILE" || false
    cp "$BATS_TEST_TMPDIR/bin/docker" "$BATS_TEST_TMPDIR/bin/podman"
    _oci_container_checks podman >/dev/null
    grep -q $'^WARN\t.*web adds powerful capabilities: NET_RAW' "$FINDINGS_FILE"
}

@test "docker: published port with ufw active is a WARN about the bypass" {
    printf '#!/bin/sh\necho "Status: active"\n' > "$BATS_TEST_TMPDIR/bin/ufw"
    _oci_container_checks docker >/dev/null
    grep -q $'^WARN\t.*web publishes 8080/tcp on all interfaces — Docker.s rules bypass ufw' "$FINDINGS_FILE"
}

@test "docker: authorization plugin on an Engine older than 29.3.1 is a WARN (CVE-2026-34040)" {
    # shellcheck disable=SC2329
    docker() {
        case "$1" in
            info) echo "$AUTHZ" ;;
            version) echo "$DVER" ;;
        esac
    }
    AUTHZ="opa-docker-authz" DVER="28.5.2" _oci_daemon_checks docker >/dev/null
    grep -q $'^WARN\t.*Docker Engine older than 29.3.1 with an authorization plugin.*CVE-2026-34040' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    AUTHZ="opa-docker-authz" DVER="29.3.1" _oci_daemon_checks docker >/dev/null
    ! grep -q "CVE-2026-34040" "$FINDINGS_FILE" || false
    AUTHZ="" DVER="27.0.3-0ubuntu1" _oci_daemon_checks docker >/dev/null
    ! grep -q "CVE-2026-34040" "$FINDINGS_FILE" || false
    AUTHZ="opa-docker-authz" DVER="30.0.0" _oci_daemon_checks docker >/dev/null
    ! grep -q "CVE-2026-34040" "$FINDINGS_FILE"
}

@test "docker: a setting of daemon.json is read with its own value" {
    [ -f /.dockerenv ] && [ "$EUID" -eq 0 ] && [ ! -e /etc/docker/daemon.json ] || skip "only in a container"
    docker() { :; }
    mkdir -p /etc/docker
    echo '{"no-new-privileges":false,"live-restore":false,"userns-remap":"","ipv6":true}' > /etc/docker/daemon.json
    _oci_daemon_checks docker >/dev/null || true
    printf '{\n  "no-new-privileges" : true,\n  "live-restore":\n true, "userns-remap": "default" }\n' > /etc/docker/daemon.json
    local bad; bad=$(cat "$FINDINGS_FILE"); : > "$FINDINGS_FILE"
    _oci_daemon_checks docker >/dev/null || true
    rm /etc/docker/daemon.json
    [ "$(grep -c '^WARN.*\(no-new-privileges not set\|userns-remap not conf\|live-restore not en\)' <<< "$bad")" -eq 3 ]
    [ "$(grep -c '^OK.*\(no-new-privileges=true\|remapping configured\|live-restore enabled\)' "$FINDINGS_FILE")" -eq 3 ]
}

@test "docker: user 0:0, root:root or 0:1000 is root, user 1000:0 is not" {
    for u in 0:0 root:root 0:1000 :5; do
        : > "$FINDINGS_FILE"; CUSER=$u _oci_container_checks docker >/dev/null
        grep -q $'^WARN\t.*Running as root: web' "$FINDINGS_FILE"
    done
    : > "$FINDINGS_FILE"; CUSER=1000:0 _oci_container_checks docker >/dev/null
    grep -q $'^OK\t.*No containers running as root' "$FINDINGS_FILE"
}

@test "docker: a mount of the host root or of /run is a sensitive path" {
    MOUNTS='/srv/data|/|/var/run/|/dev|/lib/modules|' _oci_container_checks docker >/dev/null
    grep -qF 'web mounts sensitive path: /  [CIS 5.5]' "$FINDINGS_FILE"
    grep -qF 'web mounts sensitive path: /var/run  [CIS 5.5]' "$FINDINGS_FILE"
    [ "$(grep -c 'mounts sensitive path' "$FINDINGS_FILE")" -eq 3 ]
}

@test "docker: settings that cannot be read are not an OK" {
    NOCFG=1 _oci_container_checks docker >/dev/null
    grep -q $'^WARN\t.*Could not check web: docker inspect failed' "$FINDINGS_FILE"
    ! grep -q $'^OK\t' "$FINDINGS_FILE" || false
}
