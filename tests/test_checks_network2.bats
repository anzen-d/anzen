#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_network2.bats — lib/checks/network2.sh with invented answers

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/findings"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    : > "$FINDINGS_FILE"
    # shellcheck disable=SC1090
    for f in output utils checks/network2; do source "$ANZEN_DIR/lib/$f.sh"; done
    ANZEN_PROC="$BATS_TEST_TMPDIR/proc"
    mkdir -p "$ANZEN_PROC/sys/net/ipv4/conf/"{all,default,lo,eth0,eth1}
    ip() { printf '1: lo: <LOOPBACK,UP>\n2: eth0: <UP>\n'; }
    ss() { echo header; }
    _sysctl() { eval "echo \"\${$(tr . _ <<< "$1"):-1}\""; }
}

_conf() { echo "$3" > "$ANZEN_PROC/sys/net/ipv4/conf/$1/$2"; }
_run() { : > "$FINDINGS_FILE"; run_network2_check > /dev/null || true; }

@test "network2: promiscuous mode of an interface with a peer in its name" {
    ip() { case "$*" in "-o link show") printf '1: lo: <LOOPBACK,UP>\n2: eth0@if3: <BROADCAST,PROMISC,UP>\n' ;;
                        "link show eth0") echo '2: eth0@if3: <BROADCAST,PROMISC,UP>' ;; *) return 1 ;; esac; }
    _run
    grep -q $'^FAIL\t.*Interface in promiscuous mode: eth0\t' "$FINDINGS_FILE"
}

@test "network2: tcp_syncookies=2 is on" {
    net_ipv4_tcp_syncookies=2; _run
    grep -q $'^OK\t.*SYN cookies enabled' "$FINDINGS_FILE"
    net_ipv4_tcp_syncookies=0; _run
    grep -q $'^FAIL\t.*SYN cookies not enabled' "$FINDINGS_FILE"
}

@test "network2: a service on all IPv6 addresses only is listening on all interfaces" {
    ss() { echo header; printf 'LISTEN 0 1 %s *:* x\n' '[::]:9000' '[::]:80' 0.0.0.0:80; }
    _run
    grep -qF 'Service listening on all interfaces: [::]:9000' "$FINDINGS_FILE"
    [ "$(grep -c 'listening on all interfaces: ' "$FINDINGS_FILE")" -eq 2 ]
}

@test "network2: an interface that does not forward accepts ICMP redirects with all=0" {
    net_ipv4_conf_all_accept_redirects=0
    _conf eth0 accept_redirects 0; _conf eth0 forwarding 0; _conf eth1 accept_redirects 1; _conf eth1 forwarding 0; _conf default accept_redirects 1
    _run
    grep -q $'^WARN\t.*ICMP redirects accepted\t' "$FINDINGS_FILE"
    _conf eth1 forwarding 1; _run
    grep -q $'^OK\t.*ICMP redirects disabled' "$FINDINGS_FILE"
}

@test "network2: reverse path filtering set per interface, as systemd does, is on" {
    net_ipv4_conf_all_rp_filter=0
    _conf lo rp_filter 0; _conf eth0 rp_filter 2; _conf eth1 rp_filter 1; _run
    grep -q $'^OK\t.*Reverse path filtering enabled' "$FINDINGS_FILE"
    _conf eth1 rp_filter 0; _run
    grep -q $'^WARN\t.*Reverse path filtering disabled' "$FINDINGS_FILE"
}
