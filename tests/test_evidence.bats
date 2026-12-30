#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_evidence.bats — the f_* calls of the check modules (docs/finding-v2.md).
# The f_* functions are recorders here: $CALLS gets one line per call and one
# "== LEVEL MESSAGE" line per finding, so a test sees what belongs to what.

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/findings"
    CALLS="$BATS_TEST_TMPDIR/calls"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET CALLS
    : > "$FINDINGS_FILE"; : > "$CALLS"
    # shellcheck disable=SC1091
    for f in utils http_probe output; do source "$ANZEN_DIR/lib/$f.sh"; done
    local c
    for c in f_check f_resource f_asset f_evidence f_evidence_redacted f_status f_cvss; do
        eval "$c() { local IFS='|'; printf '%s\n' \"$c|\$*\" >> \"\$CALLS\"; _PEND=\$BASHPID; }"
    done
    _PEND=""
    eval "$(declare -f _record_as | sed '1s/_record_as/_real_record_as/')"
    _record_as() {
        # Details set outside the subshell of the finding stay behind for the next one
        [ -z "$_PEND" ] || [ "$_PEND" = "$BASHPID" ] || echo "!! other subshell: $3" >> "$CALLS"
        _PEND=""
        printf '== %s %s\n' "$1" "$3" >> "$CALLS"; _real_record_as "$@"
    }
    _priv() { "$@"; }
}

_load() { local m; for m in "$@"; do source "$ANZEN_DIR/lib/checks/$m.sh"; done; }

# _of "LEVEL MESSAGE-PREFIX" — the calls that belong to that finding
_of() {
    awk -v m="== $1" 'index($0, m) == 1 { printf "%s", b; found = 1; exit }
                      /^== / { b = ""; next } { b = b $0 "\n" }
                      END { exit !found }' "$CALLS"
}

# Nothing pending at the end, and never two resources for one finding: both
# would mean that data of one finding reaches another
_no_leak() {
    ! grep '^!!' "$CALLS" || return 1
    [[ "$(tail -1 "$CALLS")" == "== "* ]] || { tail -3 "$CALLS"; return 1; }
    awk '/^== / { r = 0 } /^f_resource/ { if (r++) { print; exit 1 } }' "$CALLS"
}

# _v1 — LEVEL and ID of every finding, to compare with the output that the same
# input gave before the f_* calls existed
_v1() { cut -f1,4 "$FINDINGS_FILE" | tr '\t' ' '; }

# ── ssh ─────────────────────────────────────────────────────────────────────

_ssh() {
    _load ssh
    sshd() { printf '%s\n' 'port 22' 'permitrootlogin yes' 'passwordauthentication no' 'maxauthtries 6' 'usedns yes' \
                    'ciphers aes256-ctr' 'macs hmac-sha2-256' 'kexalgorithms curve25519-sha256'; }
    _sysctl() { echo 1024; }
    _invoking_user() { echo alice; }
    ldd() { :; }
    run_ssh_check >/dev/null || true
}

@test "evidence ssh: the value of sshd -T, or that none is set" {
    _ssh; _no_leak
    [ "$(_of 'FAIL PermitRootLogin')" = $'f_resource|service|sshd:22\nf_evidence|command|sshd -T|permitrootlogin yes' ]
    _of 'OK PermitEmptyPasswords' | grep -qxF 'f_evidence|command|sshd -T|permitemptypasswords not set'
    _of 'OK Ciphers/MACs' | grep -qxF 'f_evidence|command|sshd -T|ciphers aes256-ctr'
}

@test "evidence ssh: levels and IDs as before" {
    _ssh
    diff <(_v1 | grep -v '^INFO') - <<'V1'
WARN ssh-configuration-7e0503bf
FAIL ssh-configuration-a749529c
OK ssh-configuration-caf81e51
OK ssh-configuration-23634f8f
OK ssh-configuration-5c2cc175
WARN ssh-configuration-715f3242
OK ssh-configuration-56a539c2
OK ssh-configuration-d0ec67a8
OK ssh-configuration-ea149700
OK ssh-configuration-f68bbd80
OK ssh-configuration-01e56600
WARN ssh-configuration-999a590d
OK ssh-configuration-7a0f85b8
WARN ssh-configuration-79104ef4
WARN ssh-configuration-9d7c5ab7
WARN ssh-configuration-33b2b643
WARN ssh-configuration-dc71524c
OK ssh-configuration-3a409434
V1
}

@test "evidence ssh: settings that cannot be read are an error, not the defaults" {
    [ -r /etc/ssh/sshd_config ] && skip "this system has a readable sshd_config"
    _load ssh
    sshd() { return 1; }
    run_ssh_check >/dev/null || true
    _of 'WARN Could not read the SSH settings' | grep -qx 'f_status|error'
    # The OpenSSH version does not come from the settings: its OK may stay
    [ "$(grep '^OK' "$FINDINGS_FILE" | grep -vc 'SSHole')" -eq 0 ]
}

# ── containers ──────────────────────────────────────────────────────────────

_docker() {
    _load runtimes/oci
    docker() {
        case "$1 $*" in
            "ps "*) echo "c1 web"; [ -z "${TWO:-}" ] || echo "c2 gone" ;;
            "inspect "*c2*) return 1 ;;
            "inspect "*cap=*) printf '%s\n' cap=CAP_SYS_ADMIN pid=host ipc= sec=seccomp=unconfined \
                PATH=/bin env=POSTGRES_PASSWORD=hunter2value env=API_TOKEN=t0psecretvalue 'port=0.0.0.0 8080/tcp' ;;
            "inspect "*Privileged*) echo true ;;
            "inspect "*Config.User*) echo "" ;;
            "inspect "*NetworkMode*) echo host ;;
            "inspect "*Mounts*) echo "/etc|" ;;
            "inspect "*Memory*) echo 0 ;;
        esac
    }
    ufw() { return 1; }; systemctl() { return 1; }; iptables() { return 1; }
    section "Container Security"
    _oci_container_checks docker >/dev/null || true
}

@test "evidence docker: container as resource, setting as evidence" {
    _docker; _no_leak
    [ "$(_of 'FAIL [docker] Privileged')" = $'f_resource|container|web\nf_evidence|command|docker inspect web|HostConfig.Privileged=true' ]
    _of 'FAIL [docker] web adds' | grep -qF 'HostConfig.CapAdd: SYS_ADMIN'
}

@test "evidence docker: a value of an environment variable reaches no call" {
    _docker
    [ "$(_of 'WARN [docker] Secrets in env')" = $'f_resource|container|web\nf_evidence_redacted|command|docker inspect web' ]
    ! grep -q 'hunter2\|t0psecret' "$CALLS" "$FINDINGS_FILE" || false
}

@test "evidence docker: the real lib/finding.sh writes the same details" {
    source "$ANZEN_DIR/lib/finding.sh"
    _f_module docker_security
    _docker
    [ "$(wc -l < "$FINDINGS_FILE")" -eq "$(wc -l < "$FINDINGS_FILE.meta")" ]
    grep -qxF $'docker_security\t\tfail\t\tcontainer\tweb\t\tcommand\x1fdocker inspect web\x1fHostConfig.Privileged=true\x1ffalse' "$FINDINGS_FILE.meta"
    grep -qF $'docker inspect web\x1f[redacted]\x1ftrue' "$FINDINGS_FILE.meta"
    ! grep -q 'hunter2\|t0psecret' "$FINDINGS_FILE.meta" || false
}

@test "evidence docker: levels and IDs as before" {
    _docker
    diff <(_v1) - <<'V1'
FAIL container-security-34c73ff5
WARN container-security-3f31cc38
FAIL container-security-f0a821a0
FAIL container-security-f91ea671
FAIL container-security-04ac4402
WARN container-security-36c0f5f5
FAIL container-security-f8032e9d
WARN container-security-daf2e2ef
INFO container-security-1add529b
WARN container-security-ca8cfd59
V1
}

@test "evidence docker: a container that cannot be inspected is an error and stops the OK lines" {
    TWO=1; _docker
    _of 'WARN [docker] Could not check gone' | grep -qx 'f_status|error'
    ! grep -q $'^OK\t.*No containers' "$FINDINGS_FILE" || false
    ! grep -q 'Running as root: gone' "$FINDINGS_FILE" || false
}

@test "evidence docker: one published host port is named, for the risk engine" {
    ufw() { echo "Status: active"; }; iptables() { return 1; }
    _load runtimes/oci
    docker() {
        case "$1 $*" in
            "ps "*) echo "c1 web" ;;
            "inspect "*cap=*) printf '%s\n' 'port=0.0.0.0 80/tcp 8080' 'port=:: 80/tcp 8080' 'port=127.0.0.1 9000/tcp 9000' "${MORE:-}" ;;
            "inspect "*) echo x ;;
        esac
    }
    section "Container Security"
    _oci_container_checks docker >/dev/null 2>&1 || true
    [ "$(_of 'WARN [docker] web publishes 80/tcp on all interfaces')" = $'f_resource|container_port|web:8080\nf_evidence|command|docker inspect web|NetworkSettings.Ports: 80/tcp, on host port(s) 8080' ]
    : > "$CALLS"; MORE='port= 443/tcp 8443'
    _oci_container_checks docker >/dev/null 2>&1 || true; _no_leak
    _of 'WARN [docker] web publishes 443/tcp 80/tcp' | grep -qx 'f_resource|container|web'
}

@test "evidence services: a weakness names the port, an exposure has the type port" {
    _load services
    ss() { printf 'State Recv-Q Send-Q Local Peer\nLISTEN 0 1 0.0.0.0:6379 0.0.0.0:*\n'; }
    _svc_probe() { echo +PONG; }; _svc_http() { return 1; }; docker() { return 1; }; systemctl() { return 1; }
    run_services_check >/dev/null || true; _no_leak
    _of 'FAIL Redis (6379) exposed' | grep -qx 'f_resource|port|6379/tcp'
    _of 'FAIL Redis on 127.0.0.1:6379 accepts' | grep -qx 'f_resource|service|redis:6379'
}

# ── cve ─────────────────────────────────────────────────────────────────────

_row() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@"; }

@test "evidence cve: highest score of the finding, sources in the documented order" {
    _load cve; section "Vulnerabilities (host)"; _KEV_FILE=""
    local v3='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' v4='CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:N/VI:H/VA:L/SC:N/SI:H/SA:L'
    {
    # NVD before Red Hat, although Red Hat is higher
    _row "h (debian 12)" ssl 1.0 1.1 HIGH CVE-2026-1 2026-01-01 "{\"nvd\":{\"V2Vector\":\"AV:N/AC:L/Au:N/C:N/I:N/A:P\",\"V3Vector\":\"$v3\",\"V2Score\":10,\"V3Score\":7.5},\"redhat\":{\"V3Vector\":\"$v3\",\"V3Score\":9.9}}"
    _row "h (debian 12)" ssl 1.0 1.1 HIGH CVE-2026-2 2026-01-01 "{\"julia\":{\"V3Vector\":\"$v3\",\"V3Score\":3.1},\"redhat\":{\"V3Vector\":\"${v3/3.1/3.0}\",\"V3Score\":8.1}}"
    # Only 4.0; only 2.0; no score at all
    _row "h (debian 12)" four 1.0 1.1 HIGH CVE-2026-3 2026-01-01 "{\"ghsa\":{\"V40Vector\":\"$v4\",\"V40Score\":8.2}}"
    _row "h (debian 12)" two 1.0 1.1 HIGH CVE-2026-4 2026-01-01 '{"nvd":{"V2Vector":"AV:N/AC:M/Au:N/C:N/I:P/A:N","V2Score":4.3}}'
    _row "h (debian 12)" none 1.0 "" HIGH CVE-2026-5 2026-01-01 null
    } > "$BATS_TEST_TMPDIR/rows"
    CVE_IGNORE_UNFIXED=false _cve_report host "x %s" < "$BATS_TEST_TMPDIR/rows" >/dev/null || true
    _no_leak
    [ "$(_of 'WARN ssl')" = "f_resource|package|ssl
f_evidence|command|trivy rootfs /|ssl 1.0: CVE-2026-1 CVE-2026-2; highest CVSS: CVE-2026-2 8.1 from redhat
f_cvss|3.0|8.1|${v3/3.1/3.0}" ]
    _of 'WARN four' | grep -qxF "f_cvss|4.0|8.2|$v4"
    _of 'WARN two' | grep -qxF "f_cvss|2.0|4.3|AV:N/AC:M/Au:N/C:N/I:P/A:N"
    ! _of 'WARN none' | grep -q f_cvss || false
    # The remedy still gets the fixed version, which is the last field
    grep -q $'ssl 1.0 in host.*fixed in 1.1$' "$FINDINGS_FILE"
}

@test "evidence cve: findings of an image are about the image" {
    _load cve; section "Vulnerabilities (containers)"; _KEV_FILE=""
    _row "i (alpine 3.20)" ssl 1.0 1.1 CRITICAL CVE-2026-1 2026-01-01 null > "$BATS_TEST_TMPDIR/rows"
    _cve_report "web:1 [front,back]" "x %s" image < "$BATS_TEST_TMPDIR/rows" >/dev/null || true
    _of 'FAIL ssl 1.0 in web:1 [front,back]' | grep -qx 'f_resource|image|web:1'
}

@test "evidence cve: a failed trivy run or container list is an error" {
    _load cve
    KEV_CHECK=false
    trivy() { echo $'2026\tFATAL\tdb download failed' >&2; return 1; }
    docker() { [ "$1" = info ]; }
    run_cve_check >/dev/null || true; _no_leak
    _of 'WARN Host CVE scan failed' | grep -qx 'f_status|error'
    _of 'WARN Could not list the running containers' | grep -qx 'f_status|error'
}

# ── secrets ─────────────────────────────────────────────────────────────────

_secrets() {
    _load secrets
    printf 'db_password = hunter2value\n' > "$BATS_TEST_TMPDIR/app.conf"
    : > "$BATS_TEST_TMPDIR/.env"
    printf -- '-----BEGIN PRIVATE KEY-----\nMIIhunter2value\n' > "$BATS_TEST_TMPDIR/k.pem"; chmod 644 "$BATS_TEST_TMPDIR/k.pem"
    _key_files() { echo "$BATS_TEST_TMPDIR/k.pem"; }
    find() { case "$*" in *.conf*) echo "$BATS_TEST_TMPDIR/app.conf" ;; *.env*) echo "$BATS_TEST_TMPDIR/.env" ;; esac; }
    run_secrets_check >/dev/null || true
}

@test "evidence secrets: only redacted evidence, no value in any call" {
    _secrets; _no_leak
    _of 'WARN Possible hardcoded secret' | grep -qx "f_evidence_redacted|file|$BATS_TEST_TMPDIR/app.conf"
    _of 'FAIL World-readable private key' | grep -qx "f_evidence_redacted|file|$BATS_TEST_TMPDIR/k.pem"
    ! grep -q '^f_evidence|' "$CALLS" || false
    ! grep -q 'hunter2' "$CALLS" || false
}

@test "evidence secrets: config files are read without the file command too" {
    # Minimal images have no "file"; every file was skipped and the result was OK
    file() { return 127; }
    command() { if [ "$1 $2" = "-v file" ]; then return 1; else builtin command "$@"; fi; }
    _secrets
    grep -q 'Possible hardcoded secret' "$FINDINGS_FILE"
}

# ── pentest_external ────────────────────────────────────────────────────────

# UP=1: a site with an exposed .env, a cookie and no security headers
_external() {
    _load pentest_external
    PENTEST_TARGET="http://admin:urlpassw0rd@app.example.com"
    dig() { [ -n "$UP" ] || { echo ';; communications error to 192.0.2.53#53: timed out'; return 9; }
            case "$*" in *_dmarc*) echo '"v=DMARC1; p=none"' ;; *TXT*) echo '"v=spf1 -all"' ;; *" A "*) echo 203.0.113.5 ;; esac; }
    nmap() { if [ -n "$UP" ]; then printf '6379/tcp open redis\nNmap done: 1 IP address (1 host up) scanned\n'
             else echo 'Nmap done: 1 IP address (0 hosts up) scanned'; fi; }
    _fingerprint_port() { echo "open (no banner)"; }
    _tcp_probe() { return 1; }
    curl() {
        local a="$*"
        [ -n "$UP" ] || { [[ "$a" != *http_code* ]] || printf 000; return 7; }
        case "$a" in
            *http_code*/.env) printf 200 ;;
            *http_code*) printf 404 ;;
            *-I*) printf 'HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\nSet-Cookie: sid=c00kievalue; Path=/\r\n\r\n' ;;
            */.env) echo 'DB_PASSWORD=hunter2value' ;;
        esac
    }
    run_pentest_external_check >/dev/null || true
}

@test "evidence external: URL and header as evidence, no secret, cookie or login" {
    UP=1; _external; _no_leak
    [ "$(_of 'FAIL Secret content at /.env')" = $'f_resource|url|http://app.example.com/.env\nf_evidence_redacted|network|http://app.example.com/.env' ]
    _of 'WARN Missing X-Frame-Options' | grep -qxF 'f_evidence|network|http://app.example.com/|no X-Frame-Options header'
    _of 'WARN Cookie missing Secure' | grep -qx 'f_evidence_redacted|network|http://app.example.com/'
    _of 'FAIL High-risk port 6379' | grep -qx 'f_resource|port|203.0.113.5:6379'
    _of 'FAIL DMARC policy: none' | grep -qF 'p=none'
    ! grep '^f_' "$CALLS" | grep -q 'hunter2\|c00kie\|urlpassw0rd' || false
}

@test "external: v1 report and terminal hide found secrets and the target login" {
    # The IDs in the test below are from before the values were hidden
    UP=1; _external
    run run_pentest_external_check
    ! grep -q 'hunter2\|urlpassw0rd' "$FINDINGS_FILE" || false
    [[ "$output" != *hunter2* && "$output" != *urlpassw0rd* ]] || false
    grep -q $'^FAIL\t.*  ↳ Password field: value hidden\t' "$FINDINGS_FILE"
    PENTEST_TARGET="admin:urlpassw0rd@app.example.com"
    : > "$FINDINGS_FILE"
    run run_pentest_external_check
    ! grep -q 'urlpassw0rd' "$FINDINGS_FILE" || false
    [[ "$output" != *urlpassw0rd* ]] || false
}

@test "evidence external: levels and IDs as before" {
    UP=1; _external
    diff <(_v1 | grep -v '^INFO') - <<'V1'
OK pentest-external-recon-admin-a9a12982
OK pentest-external-recon-admin-13d7baed
OK pentest-external-recon-admin-718d21f5
FAIL pentest-external-recon-admin-2c24d24b
FAIL pentest-external-port-scan-admin-203-0-113-5-d3875d80
WARN pentest-external-http-security-headers-99e349d4
WARN pentest-external-http-security-headers-7d3e1f3e
WARN pentest-external-http-security-headers-4e1c23f7
WARN pentest-external-http-security-headers-e6c2d0b4
WARN pentest-external-http-security-headers-d5b971d2
WARN pentest-external-http-security-headers-f4d0ccef
WARN pentest-external-http-security-headers-cfac5ab4
WARN pentest-external-http-security-headers-1e9ae0d3
WARN pentest-external-http-security-headers-bf3c9c0d
WARN pentest-external-http-security-headers-ecc76673
FAIL pentest-external-sensitive-paths-45724210
FAIL pentest-external-sensitive-paths-396940e6
OK pentest-external-http-methods-54a21314
OK pentest-external-open-redirect-a34a8047
FAIL pentest-external-clickjacking-458ebe3d
OK pentest-external-information-disclosure-7c0844bf
V1
}

@test "evidence external: a target that does not answer gives no OK" {
    UP=""; _external; _no_leak
    ! grep -q '^OK' "$FINDINGS_FILE" || { grep '^OK' "$FINDINGS_FILE"; false; }
    _of 'WARN Port scan of' | grep -qx 'f_status|error'
    _of 'WARN Could not check sensitive paths' | grep -qx 'f_status|error'
    # dig prints errors on stdout: they are not a DMARC record
    _of 'WARN No DMARC record found' | grep -qx 'f_status|error'
}

# ── pentest (local) ─────────────────────────────────────────────────────────

@test "evidence pentest: a failed nmap is an error, a missing header names the URL" {
    _load pentest
    nmap() { echo '8080/tcp open http'; return "${RC:-0}"; }
    _tcp_open() { return 1; }
    curl() { case "$*" in *http_code*) printf 404 ;; *-I*) printf 'HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\n' ;; esac; }
    run_pentest_check >/dev/null || true; _no_leak
    [ "$(_of 'OK :8080 — X-Frame-Options')" = $'f_resource|url|http://127.0.0.1:8080/\nf_evidence|network|http://127.0.0.1:8080/|X-Frame-Options: DENY' ]
    grep -q $'^WARN\t.*:8080 — Missing Strict-Transport-Security' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*:8080 — Missing Permissions-Policy' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"; : > "$CALLS"
    nmap() { return 1; }
    run_pentest_check >/dev/null || true
    _of 'WARN Port scan of localhost failed' | grep -qx 'f_status|error'
    ! grep -q 'No unexpected open ports' "$FINDINGS_FILE" || false
}

# ── network, network2, kernel ───────────────────────────────────────────────

_network2() {
    _load network2
    export ANZEN_PROC="$BATS_TEST_TMPDIR/none"   # not the interfaces of this host
    ip() { [ -z "${BROKEN:-}" ] || return 1
           case "$*" in *eth1*) echo '3: eth1: <BROADCAST,PROMISC,UP>' ;; *"link show") printf '2: eth0: <UP>\n3: eth1: <UP>\n4: wg0: <UP>\n' ;; esac; }
    ss() { [ -z "${BROKEN:-}" ] || return 1
           printf 'State Recv-Q Send-Q Local Peer Process\nLISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx"))\n'; }
    _sysctl() { [ -z "${BROKEN:-}" ] && echo 0; }
    run_network2_check >/dev/null || true
}

@test "evidence network2: sysctl value, interface flag and listener" {
    _network2; _no_leak
    _of 'FAIL Interface in promiscuous mode: eth1' | grep -qx 'f_resource|interface|eth1'
    _of 'WARN Reverse path filtering disabled' | grep -qx 'f_evidence|command|sysctl -n net.ipv4.conf.all.rp_filter|0'
    _of 'WARN Service listening on all' | grep -qxF 'f_evidence|command|ss -tlnp|0.0.0.0:80 users:(("nginx"))'
    _of 'WARN Service listening on all' | grep -qx 'f_resource|port|80/tcp'
}

@test "evidence network2: levels and IDs as before" {
    [ -d /proc/sys/net/ipv6 ] || skip "no IPv6"
    _network2
    diff <(_v1) - <<'V1'
FAIL network-advanced-dcab647c
WARN network-advanced-340f59b2
INFO network-advanced-920ae619
OK network-advanced-9bd062c8
OK network-advanced-a2de50b8
OK network-advanced-2fab4d88
WARN network-advanced-300d2509
FAIL network-advanced-f5267fc4
WARN network-advanced-86f9665d
V1
}

@test "evidence network2: ip, ss and sysctl that fail are errors, never OK" {
    BROKEN=1; _network2
    ! grep -qE $'^OK\t.*(promiscuous|tunnel|forwarding disabled|listening)' "$FINDINGS_FILE" || false
    [ "$(grep -c '^f_status|error' "$CALLS")" -eq 3 ]
}

@test "network: an inactive UFW is not active" {
    _load network
    ufw() { echo "Status: $UFW"; }
    sshd() { echo "port 22"; }; ss() { :; }; nft() { :; }; iptables() { :; }; systemctl() { return 1; }
    UFW=inactive; run_network_check >/dev/null || true
    grep -q $'^FAIL\t.*UFW installed but INACTIVE' "$FINDINGS_FILE"
    ! grep -q 'UFW firewall is active' "$FINDINGS_FILE" || false
    UFW=active; run_network_check >/dev/null || true
    _of 'OK UFW firewall is active' | grep -qx 'f_evidence|command|ufw status|Status: active'
}

@test "evidence kernel: unreadable forwarding is not reported as disabled" {
    _load kernel
    _sysctl() { [ "$1" = kernel.kptr_restrict ] && echo 1; }
    run_kernel_check >/dev/null || true; _no_leak
    _of 'WARN kptr_restrict' | grep -qx 'f_evidence|command|sysctl -n kernel.kptr_restrict|1'
    ! grep -q $'^OK\t.*IP forwarding disabled' "$FINDINGS_FILE" || false
    _of 'INFO net.ipv4.ip_forward: could not be read' | grep -qx 'f_status|error'
}

# ── users, packages, compromise, images ─────────────────────────────────────

@test "evidence users: sudo rules that cannot be listed are an error" {
    _load users
    export ANZEN_ETC="$BATS_TEST_TMPDIR"; : > "$ANZEN_ETC/passwd"   # no other users
    _invoking_user() { echo alice; }
    sudo() { return 1; }
    run_users_check >/dev/null || true; _no_leak
    _of 'WARN Could not read the sudo rules of alice' | grep -qx 'f_status|error'
    ! grep -q 'No NOPASSWD sudo rules' "$FINDINGS_FILE" || false
    sudo() { echo '    (ALL) NOPASSWD: ALL'; }
    run_users_check >/dev/null || true
    _of 'FAIL NOPASSWD: ALL' | grep -q 'f_evidence|command|sudo -l -U alice| (ALL) NOPASSWD: ALL'
}

@test "evidence packages: a failed package manager is not 'up to date'" {
    _load packages
    command() { case "$2" in trivy|debsecan) return 1 ;; *) builtin command "$@" ;; esac; }
    systemctl() { echo active; }; rpm() { :; }; dpkg() { :; }
    apt-get() { return 100; }; dnf() { return "$RC"; }; apk() { return 1; }
    OS_FAMILY=debian; run_packages_check >/dev/null || true
    OS_FAMILY=alpine; run_packages_check >/dev/null || true
    OS_FAMILY=rhel RC=1; run_packages_check >/dev/null || true
    ! grep -q 'All packages up to date' "$FINDINGS_FILE" || false
    [ "$(grep -c $'^WARN\t.*Could not check for package updates' "$FINDINGS_FILE")" -eq 3 ]
    OS_FAMILY=rhel RC=0; run_packages_check >/dev/null || true
    grep -q $'^OK\t.*All packages up to date' "$FINDINGS_FILE"
}

@test "evidence packages: a failed debsecan is not 'no known CVEs'" {
    _load packages
    command() { case "$2" in trivy) return 1 ;; debsecan) return 0 ;; *) builtin command "$@" ;; esac; }
    apt-get() { :; }; dpkg() { return 1; }; lsb_release() { echo trixie; }
    debsecan() { return 1; }
    OS_FAMILY=debian; run_packages_check >/dev/null || true
    _of 'WARN CVE scan with debsecan failed' | grep -qx 'f_status|error'
    ! grep -q 'No known CVEs' "$FINDINGS_FILE" || false
}

@test "evidence compromise: missing ss or an unfinished search is not OK" {
    _load compromise
    section "Indicators of Compromise"
    printf 'ip\t203.0.113.66\tTestWorm\tc2\tref\n' > "$BATS_TEST_TMPDIR/ioc"
    export ANZEN_IOC_FILE="$BATS_TEST_TMPDIR/ioc" IOC_SCAN_DIRS="$BATS_TEST_TMPDIR"
    ss() { return 1; }; timeout() { return 124; }
    _compromise_ioc_check >/dev/null || true; _no_leak
    ! grep -q '^OK' "$FINDINGS_FILE" || false
    [ "$(grep -c '^f_status|error' "$CALLS")" -eq 2 ]
    ss() { echo '0 0 192.0.2.1:5000 203.0.113.66:443'; }; timeout() { :; }
    _compromise_ioc_check >/dev/null || true
    _of 'FAIL Connection to a known malware server' | grep -qx 'f_resource|address|203.0.113.66'
}

@test "evidence images: an unknown upstream digest is said, the image is the resource" {
    _load images
    _image_runtime() { echo fakert; }
    fakert() { case "$1 $2" in "ps -q") echo c1 ;; "inspect --format") printf 'app:latest\tsha256:a\t/web\n' ;; "image inspect") [ "$4" != '{{.Id}}' ] || echo sha256:a ;; esac; }
    curl() { return 6; }
    run_images_check >/dev/null || true; _no_leak
    _of 'WARN Unpinned image tag: app:latest' | grep -qx 'f_resource|image|app:latest'
    _of 'INFO Upstream digest unknown for running images (1)' | grep -qx 'f_status|error'
}
