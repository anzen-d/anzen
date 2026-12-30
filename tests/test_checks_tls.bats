#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_tls.bats — lib/checks/tls.sh against local TLS servers

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/findings"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    : > "$FINDINGS_FILE"
    command -v openssl >/dev/null || skip "openssl not installed"
    # shellcheck disable=SC1090
    for f in output utils checks/tls; do source "$ANZEN_DIR/lib/$f.sh"; done
    T="$BATS_TEST_TMPDIR"
    SRV=""
}

teardown() { [ -z "$SRV" ] || kill "$SRV" 2>/dev/null || true; }

# _cert DAYS — self-signed certificate in $T/c and $T/k
_cert() { openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/k" -out "$T/c" -subj /CN=localhost -days "$1" 2>/dev/null; }

# _serve ADDRESS ARGS... — TLS server on ADDRESS:8443
_serve() {
    local a=$1; shift
    openssl s_server -quiet -accept "$a:8443" -cert "$T/c" -key "$T/k" -www "$@" < /dev/null > /dev/null 2>&1 &
    SRV=$!
    for _ in $(seq 100); do (: < "/dev/tcp/$a/8443") 2>/dev/null && break; sleep 0.2; done
}

@test "tls: a service on one address that is not 127.0.0.1 is checked there" {
    _cert 5; _serve 127.0.0.2
    ss() { printf 'h\nLISTEN 0 0 127.0.0.2:8443 0.0.0.0:*\n'; }
    find() { :; }
    run_tls_check >/dev/null || true
    grep -qE $'^FAIL\t.*TLS cert on port 8443 expires in [45]d' "$FINDINGS_FILE"
}

@test "tls: a port that accepts and says nothing does not stop the audit" {
    ss() { printf 'h\nLISTEN 0 0 127.0.0.1:8443 0.0.0.0:*\n'; }
    find() { :; }
    python3 -c 'import socket,time
s=socket.create_server(("127.0.0.1",8443)); time.sleep(120)' & SRV=$!
    for _ in $(seq 100); do (: < /dev/tcp/127.0.0.1/8443) 2>/dev/null && break; sleep 0.2; done
    local start=$SECONDS
    run_tls_check >/dev/null || true
    [ $((SECONDS - start)) -lt 60 ]
}

@test "tls: a server that accepts TLS 1.0 is found by an OpenSSL 3 client" {
    _cert 90; _serve 127.0.0.1 -tls1 -cipher DEFAULT@SECLEVEL=0
    ss() { printf 'h\nLISTEN 0 0 127.0.0.1:8443 0.0.0.0:*\n'; }
    find() { :; }
    # The first look must see the certificate of this TLS 1.0 server too
    openssl s_client -connect 127.0.0.1:8443 -tls1 -cipher DEFAULT@SECLEVEL=0 </dev/null 2>&1 \
        | grep "Cipher is" | grep -qv NONE || skip "this OpenSSL has no TLS 1.0"
    kill "$SRV"; wait "$SRV" 2>/dev/null || true
    _serve 127.0.0.1 -cipher DEFAULT@SECLEVEL=0 -no_ssl3
    run_tls_check >/dev/null || true
    grep -q $'^FAIL\t.*TLSv1.0 accepted on port 8443' "$FINDINGS_FILE"
}

@test "tls: the old certificates in the archive of certbot are not findings, the current one is" {
    [ -f /.dockerenv ] && [ "$EUID" -eq 0 ] && [ ! -e /etc/letsencrypt ] || skip "only in a container"
    local a=/etc/letsencrypt/archive/example.com l=/etc/letsencrypt/live/example.com
    mkdir -p "$a" "$l"
    ss() { :; }
    _cert 90; cp "$T/c" "$a/cert1.pem"; _cert 5; cp "$T/c" "$a/cert2.pem"
    ln -s ../../archive/example.com/cert2.pem "$l/cert.pem"
    run_tls_check >/dev/null || true
    rm -r /etc/letsencrypt
    # The path is the one of earlier versions, and so is the ID
    grep -qE $'^FAIL\t.*Certificate expires in [45]d: /etc/letsencrypt/archive/example.com/cert2.pem' "$FINDINGS_FILE"
    ! grep -q cert1.pem "$FINDINGS_FILE" || false
}

@test "tls: dates of openssl are read with the date of BusyBox" {
    command -v busybox >/dev/null || skip "no BusyBox"
    date() { busybox date "$@"; }
    _cert 5; _serve 127.0.0.1
    ss() { printf 'h\nLISTEN 0 0 127.0.0.1:8443 0.0.0.0:*\n'; }
    find() { :; }
    run_tls_check >/dev/null || true
    grep -qE $'^FAIL\t.*TLS cert on port 8443 expires in [45]d' "$FINDINGS_FILE"
}
