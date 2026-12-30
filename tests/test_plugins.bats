#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_plugins.bats — plugins/ catalogue

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/finding.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/utils.sh"
    T="$BATS_TEST_TMPDIR"
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp" "${FINDINGS_FILE}.meta"; }

@test "every plugin defines run_<name>_check and is quiet without settings" {
    for f in "$ANZEN_DIR"/plugins/*.sh; do
        name=$(basename "$f" .sh)
        bash -n "$f"
        (
            # shellcheck disable=SC1090
            source "$f"
            declare -f "run_${name}_check" > /dev/null
            "run_${name}_check" > /dev/null
        )
    done
    [ "$(grep -cE "^(FAIL|WARN)	" "$FINDINGS_FILE")" -eq 0 ]
}

@test "backup_age: fresh, stale, missing and malformed entries" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/backup_age.sh"
    mkdir -p "$T/fresh/snapshots" "$T/stale" "$T/empty"
    touch "$T/fresh/snapshots/a"
    touch -d '5 days ago' "$T/stale/old"
    BACKUP_AGE_PATHS="$T/fresh/snapshots:1 $T/stale:2 $T/missing:1 $T/empty:1 nonsense" \
        run_backup_age_check > /dev/null
    grep -q "^OK	Backup Age	Newest backup in $T/fresh/snapshots is 0 hours old" "$FINDINGS_FILE"
    grep -q "^FAIL	Backup Age	Newest backup in $T/stale is 1[12][0-9] hours old (limit 2 days)" "$FINDINGS_FILE"
    grep -q "^FAIL	Backup Age	Backup location missing: $T/missing" "$FINDINGS_FILE"
    grep -q "^FAIL	Backup Age	No backup files in $T/empty" "$FINDINGS_FILE"
    grep -q "^WARN	Backup Age	.*'nonsense' is not PATH:MAX_DAYS" "$FINDINGS_FILE"
    cut -f3 "$FINDINGS_FILE.meta" | grep -qx error   # could not check, not a problem found
}

@test "backup_age: the finding ID does not change as the backup ages" {
    a=$(_finding_id "Backup Age" "Newest backup in /b is 50 hours old (limit 2 days)")
    b=$(_finding_id "Backup Age" "Newest backup in /b is 73 hours old (limit 2 days)")
    [ "$a" = "$b" ]
}

@test "cert_expiry: skipped with --offline; endpoint parsing; unreachable is a WARN" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/cert_expiry.sh"
    CERT_EXPIRY_HOSTS="example.com" OFFLINE=true run_cert_expiry_check > /dev/null
    grep -q "^INFO	.*--offline" "$FINDINGS_FILE"
    command -v openssl >/dev/null || skip "openssl not installed"
    : > "$FINDINGS_FILE"
    # Port 1 on loopback: nothing listens there
    CERT_EXPIRY_HOSTS="127.0.0.1:1 [::1]:1" CERT_EXPIRY_TIMEOUT=2 run_cert_expiry_check > /dev/null
    grep -q "^WARN	.*No TLS certificate from 127.0.0.1:1" "$FINDINGS_FILE"
    grep -q "^WARN	.*No TLS certificate from ::1:1" "$FINDINGS_FILE"
}

@test "cert_expiry: a local TLS server's certificate expiry is reported" {
    command -v openssl >/dev/null || skip "openssl not installed"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/cert_expiry.sh"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/k" -out "$T/c" -subj /CN=localhost -days 5 2>/dev/null
    port=$(( 20000 + RANDOM % 20000 ))
    openssl s_server -quiet -accept "$port" -cert "$T/c" -key "$T/k" -www < /dev/null > /dev/null 2>&1 &
    srv=$!
    # A busy host can take more than a second to start it
    for _ in $(seq 100); do (: < "/dev/tcp/localhost/$port") 2>/dev/null && break; sleep 0.2; done
    CERT_EXPIRY_HOSTS="localhost:$port" run_cert_expiry_check > /dev/null
    kill "$srv" 2>/dev/null || true
    grep -qE "^FAIL	.*Certificate of localhost:$port expires in [45] days" "$FINDINGS_FILE"
}

@test "cert_expiry: the date of BusyBox reads the dates of openssl" {
    command -v busybox >/dev/null || skip "no BusyBox"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/cert_expiry.sh"
    openssl() { cat >/dev/null; echo "notAfter=Dec  5 22:20:07 2020 GMT"; }
    date() { busybox date "$@"; }
    CERT_EXPIRY_HOSTS=example.com run_cert_expiry_check > /dev/null
    grep -q "^FAIL	.*Certificate of example.com:443 EXPIRED" "$FINDINGS_FILE"
}

@test "backup_age: a path that is a link to the folder of the backups" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/backup_age.sh"
    mkdir -p "$T/real"; touch "$T/real/db.sql"; ln -s real "$T/latest"
    BACKUP_AGE_PATHS="$T/latest:1" run_backup_age_check > /dev/null
    grep -q "^OK	.*Newest backup in $T/latest is 0 hours old" "$FINDINGS_FILE"
}

_npm_host() {
    # _npm_host ID NAME BODY — write a proxy host file like NPM generates
    mkdir -p "$T/npm/nginx/proxy_host"
    printf '# %s\nserver {\n  listen 80;\n%s\n  server_name %s;\n}\n' "$2" "$3" "$2" > "$T/npm/nginx/proxy_host/$1.conf"
}

@test "nginx_proxy_manager: open, protected, public and plain-HTTP hosts" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/nginx_proxy_manager.sh"
    ss() { printf 'h\nLISTEN 0 0 0.0.0.0:81 0.0.0.0:*\n'; }
    _npm_host 1 open.lan.example $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;'
    _npm_host 2 acl.lan.example $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;\n    # Access Rules: 1 total\n    allow 10.0.0.0/8;\n    deny all;'
    _npm_host 3 sso.lan.example $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;\ninclude /data/nginx/snippets/authelia-location.conf;'
    _npm_host 4 www.example.com $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;'
    _npm_host 5 nossl.lan.example $'    auth_basic "Authorization required";'
    _npm_host 6 noforce.lan.example $'listen 443 ssl;\n  deny all;'
    _npm_host 7 off.lan.example $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;\n  auth_basic off;\n  #deny all;'
    NPM_DATA_DIR="$T/npm" NPM_PUBLIC_HOSTS="*.example.com" run_nginx_proxy_manager_check > /dev/null
    grep -q "^WARN	.*Proxy host open.lan.example has no access list" "$FINDINGS_FILE"
    grep -q "^WARN	.*Proxy host off.lan.example has no access list" "$FINDINGS_FILE"
    [ "$(grep -cE "(acl|sso|nossl|noforce).lan.example has no access" "$FINDINGS_FILE")" -eq 0 ]
    [ "$(grep -c "www.example.com" "$FINDINGS_FILE")" -eq 0 ]
    grep -q "^WARN	.*nossl.lan.example serves plain HTTP only" "$FINDINGS_FILE"
    grep -q "^WARN	.*noforce.lan.example does not force HTTPS" "$FINDINGS_FILE"
    grep -q "^INFO	.*7 proxy hosts, 1 public by NPM_PUBLIC_HOSTS, 2 without access control" "$FINDINGS_FILE"
    grep -q "^WARN	.*admin UI port 81" "$FINDINGS_FILE"
}

@test "nginx_proxy_manager: access control of one location is not that of the host" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/nginx_proxy_manager.sh"
    ss() { :; }
    local tls=$'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;\n'
    _npm_host 1 part.lan.example "$tls"$'  location /admin {\n    if ($x) { return 403; }\n    deny all;\n  }\n  location / {\n    include conf.d/include/proxy.conf;\n  }'
    _npm_host 2 root.lan.example "$tls"$'  location ~* \\.css$ {\n    expires 1d;\n  }\n  location / {\n    deny all;\n  }'
    NPM_DATA_DIR="$T/npm" run_nginx_proxy_manager_check > /dev/null
    grep -q "^WARN	.*Proxy host part.lan.example has no access list" "$FINDINGS_FILE"
    ! grep -q "root.lan.example has no access" "$FINDINGS_FILE" || false
}

@test "nginx_proxy_manager: a file that cannot be read is not an OK" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/nginx_proxy_manager.sh"
    ss() { :; }
    _npm_host 1 acl.lan.example $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;\n  deny all;'
    _npm_host 2 open.lan.example ""
    _priv() { [[ "$*" != cat*/2.conf ]] || return 1; "$@"; }
    NPM_DATA_DIR="$T/npm" run_nginx_proxy_manager_check > /dev/null
    grep -q "^WARN	.*Could not read all proxy host files" "$FINDINGS_FILE"
    ! grep -q "Every non-public proxy host" "$FINDINGS_FILE" || false
}

@test "nginx_proxy_manager: admin port 81 on a LAN address is not flagged" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/nginx_proxy_manager.sh"
    ss() { printf 'h\nLISTEN 0 0 192.0.2.10:81 0.0.0.0:*\n'; }
    _npm_host 1 acl.lan.example $'listen 443 ssl;\n    include conf.d/include/force-ssl.conf;\n  deny all;'
    NPM_DATA_DIR="$T/npm" run_nginx_proxy_manager_check > /dev/null
    [ "$(grep -c "admin UI port 81" "$FINDINGS_FILE")" -eq 0 ]
}

@test "nginx_proxy_manager: wrong NPM_DATA_DIR is a WARN" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/nginx_proxy_manager.sh"
    NPM_DATA_DIR="$T/nope" run_nginx_proxy_manager_check > /dev/null
    grep -q "^WARN	.*No proxy hosts under $T/nope" "$FINDINGS_FILE"
    cut -f3 "$FINDINGS_FILE.meta" | grep -qx error   # could not check, not a problem found
}


# ── proxmox ──────────────────────────────────────────────────────────────
# pvesh stub: answers "pvesh get PATH ... --output-format json" from $T/pve/
_pve_stub() {
    mkdir -p "$T/pve" "$T/priv"
    # sudo would bypass the stubs and ask the real API on a Proxmox VE node
    _priv() { "$@"; }
    export ANZEN_PVE_PRIV="$T/priv"
    printf 'bob:$5$x$y::\nexpired:$5$x$y::\n' > "$T/priv/shadow.cfg"
    getent() {
        case "$2" in
            root) echo 'root:$y$x$y:19000:0:99999:7:::' ;;
            locked) echo 'locked:!:19000:0:99999:7:::' ;;
            *) return 2 ;;
        esac
    }
    pvesh() {
        local f
        f="$T/pve/$(printf '%s' "$2" | tr '/' '_').json"
        [ -f "$f" ] && cat "$f"
    }
}
_pve_file() { mkdir -p "$T/pve"; printf '%s' "$2" > "$T/pve/$(printf '%s' "$1" | tr '/' '_').json"; }

@test "proxmox: second factor, tokens, firewall, web UI, backups, privileged CT, repositories" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/proxmox.sh"
    _pve_stub
    ss() { printf 'h\nLISTEN 0 0 *:8006 *:*\n'; }
    _pve_file /access/users '[
      {"userid":"root@pam","enable":1,"realm-type":"pam","tokens":[{"tokenid":"ci","privsep":0},{"tokenid":"mon","privsep":1}]},
      {"userid":"alice@pve","enable":1,"realm-type":"pve"},
      {"userid":"bob@pve","realm-type":"pve"},
      {"userid":"carol@sso","enable":1,"realm-type":"openid"},
      {"userid":"tokenonly@pve","enable":1,"realm-type":"pve"},
      {"userid":"expired@pve","enable":1,"expire":1000000000,"realm-type":"pve"},
      {"userid":"locked@pam","enable":1,"expire":0,"realm-type":"pam"},
      {"userid":"gone@pam","enable":1,"realm-type":"pam"},
      {"userid":"dave@pam","enable":0,"realm-type":"pam"},
      {"userid":"erin@corp","enable":1,"realm-type":"ldap"}]'
    _pve_file /access/tfa '[
      {"userid":"alice@pve","entries":[{"type":"totp","id":"t1"}]},
      {"userid":"bob@pve","entries":[{"type":"recovery","id":"r"},{"type":"webauthn","id":"w","enable":0}]}]'
    _pve_file /access/domains/pam '{"type":"pam"}'
    _pve_file /access/domains/pve '{"type":"pve"}'
    _pve_file /access/domains/corp '{"type":"ldap","tfa":"type=oath"}'
    _pve_file /cluster/firewall/options '{"digest":"x"}'
    _pve_file /cluster/backup-info/not-backed-up '[{"type":"qemu","vmid":104}]'
    _pve_file /cluster/status '[{"type":"cluster","name":"c"},{"type":"node","name":"n1","local":1}]'
    _pve_file /nodes/n1/lxc '[{"vmid":103,"name":"dns"},{"vmid":105,"name":"old"}]'
    _pve_file /nodes/n1/lxc/103/config '{"unprivileged":1}'
    _pve_file /nodes/n1/lxc/105/config '{"hostname":"old"}'
    _pve_file /nodes/n1/apt/repositories '{"files":[{"path":"/etc/apt/sources.list.d/ceph.list","repositories":[{"Enabled":1}]},{"path":"/etc/apt/sources.list.d/old.list","repositories":[{"Enabled":1},{"Enabled":0}]}],
      "infos":[{"kind":"origin","message":"Debian","path":"/etc/apt/sources.list","index":0},{"kind":"warning","message":"old suite '"'bookworm'"' configured!","path":"/etc/apt/sources.list.d/ceph.list","index":0},{"kind":"warning","message":"old suite '"'bullseye'"' configured!","path":"/etc/apt/sources.list.d/old.list","index":1}],
      "standard-repos":[{"handle":"enterprise","name":"Enterprise","status":1},{"handle":"no-subscription","name":"No-Subscription","status":1},{"handle":"ceph-squid-enterprise","name":"Ceph Squid Enterprise","status":0}]}'
    _pve_file /nodes/n1/subscription '{"status":"notfound"}'
    ANZEN_PVEPROXY_DEFAULTS="$T/nope" run_proxmox_check > /dev/null

    grep -q "^WARN	.*user root@pam has no second factor" "$FINDINGS_FILE"
    grep -q "^WARN	.*user bob@pve has no second factor" "$FINDINGS_FILE"
    [ "$(grep -cE "(alice@pve|carol@sso|dave@pam|erin@corp|tokenonly@pve|expired@pve|locked@pam|gone@pam) has no second factor" "$FINDINGS_FILE")" -eq 0 ]
    grep -q "^WARN	.*API token root@pam!ci has all privileges" "$FINDINGS_FILE"
    [ "$(grep -c "root@pam!mon" "$FINDINGS_FILE")" -eq 0 ]
    grep -q "^WARN	.*datacenter firewall is off" "$FINDINGS_FILE"
    grep -q "^WARN	.*web interface (port 8006) accepts every client address" "$FINDINGS_FILE"
    grep -q "^WARN	.*guest 104 (qemu) is in no backup job" "$FINDINGS_FILE"
    grep -q "^WARN	.*container 105 is privileged" "$FINDINGS_FILE"
    [ "$(grep -c "container 103 " "$FINDINGS_FILE")" -eq 0 ]
    grep -q "^WARN	.*APT repository /etc/apt/sources.list.d/ceph.list: old suite 'bookworm' configured!" "$FINDINGS_FILE"
    grep -q "^WARN	.*Enterprise repository is on without an active subscription" "$FINDINGS_FILE"
    [ "$(grep -c "Ceph Squid Enterprise repository" "$FINDINGS_FILE")" -eq 0 ]
    [ "$(grep -c "bullseye" "$FINDINGS_FILE")" -eq 0 ]
    # every remedy is advice only
    [ -z "$(cut -f5 "$FINDINGS_FILE" | grep -v '^$' | grep -v '^#')" ]
}

@test "proxmox: a well-set node gives OK lines and no warnings" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/proxmox.sh"
    _pve_stub
    ss() { printf 'h\nLISTEN 0 0 *:8006 *:*\n'; }
    _pve_file /access/users '[{"userid":"root@pam","enable":1,"realm-type":"pam","tokens":[{"tokenid":"mon","privsep":1}]},{"userid":"x@sso","enable":1,"realm-type":"openid"}]'
    _pve_file /access/tfa '[{"userid":"root@pam","entries":[{"type":"webauthn","id":"w","enable":1}]}]'
    _pve_file /cluster/firewall/options '{"enable":1}'
    _pve_file /cluster/backup-info/not-backed-up '[]'
    _pve_file /cluster/status '[{"type":"node","name":"n1","local":1}]'
    _pve_file /nodes/n1/lxc '[]'
    _pve_file /nodes/n1/apt/repositories '{"infos":[],"standard-repos":[{"handle":"enterprise","name":"Enterprise","status":1}]}'
    _pve_file /nodes/n1/subscription '{"status":"Active"}'
    ANZEN_PVEPROXY_DEFAULTS="$T/nope" run_proxmox_check > /dev/null
    [ "$(grep -cE "^(FAIL|WARN)	" "$FINDINGS_FILE")" -eq 0 ]
    grep -q "^OK	.*Every Proxmox VE password login has a second factor" "$FINDINGS_FILE"
    grep -q "^OK	.*datacenter firewall is on" "$FINDINGS_FILE"
    grep -q "^OK	.*Every Proxmox VE guest is in a backup job" "$FINDINGS_FILE"
}

@test "proxmox: ALLOW_FROM in /etc/default/pveproxy silences the web interface warning; unreadable API is a WARN" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/proxmox.sh"
    _pve_stub
    ss() { printf 'h\nLISTEN 0 0 *:8006 *:*\n'; }
    _pve_file /access/users '[]'
    _pve_file /cluster/firewall/options '{}'
    printf 'ALLOW_FROM="192.0.2.0/24"\nDENY_FROM="all"\n' > "$T/pveproxy"
    ANZEN_PVEPROXY_DEFAULTS="$T/pveproxy" run_proxmox_check > /dev/null
    grep -q "datacenter firewall is off" "$FINDINGS_FILE"
    [ "$(grep -c "web interface" "$FINDINGS_FILE")" -eq 0 ]

    : > "$FINDINGS_FILE"
    rm "$T/pve/_access_users.json"
    run_proxmox_check > /dev/null
    grep -q "^WARN	.*Cannot read the Proxmox VE API" "$FINDINGS_FILE"
    cut -f3 "$FINDINGS_FILE.meta" | grep -qx error   # could not check, not a problem found
}

@test "proxmox: only DENY_FROM all or POLICY deny limits the web interface" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/proxmox.sh"
    _pve_stub
    ss() { printf 'h\nLISTEN 0 0 *:8006 *:*\n'; }
    _pve_file /access/users '[]'
    _pve_file /cluster/firewall/options '{}'
    _web() {
        : > "$FINDINGS_FILE"
        printf "$1" > "$T/pveproxy"
        ANZEN_PVEPROXY_DEFAULTS="$T/pveproxy" run_proxmox_check > /dev/null
        grep -c "^WARN	.*accepts every client address" "$FINDINGS_FILE" || true
    }
    [ "$(_web 'ALLOW_FROM="192.0.2.0/24"\n')" -eq 1 ]
    [ "$(_web 'ALLOW_FROM="192.0.2.0/24"\nDENY_FROM="198.51.100.7"\n')" -eq 1 ]
    [ "$(_web 'DENY_FROM=""\n')" -eq 1 ]
    [ "$(_web '#DENY_FROM="all"\n')" -eq 1 ]
    [ "$(_web 'ALLOW_FROM="all"\nDENY_FROM="all"\n')" -eq 1 ]
    [ "$(_web 'ALLOW_FROM="192.0.2.0/24"\nPOLICY="deny"\n')" -eq 0 ]
    [ "$(_web "ALLOW_FROM='192.0.2.0/24'\nDENY_FROM='0/0,::/0'  # rest\n")" -eq 0 ]
}

@test "proxmox: a firewall off on the node alone is a WARN" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/proxmox.sh"
    _pve_stub
    ss() { printf 'h\nLISTEN 0 0 *:8006 *:*\n'; }
    _pve_file /access/users '[]'
    _pve_file /cluster/firewall/options '{"enable":1}'
    _pve_file /cluster/status '[{"type":"node","name":"n1","local":1}]'
    _pve_file /nodes/n1/firewall/options '{"enable":0}'
    ANZEN_PVEPROXY_DEFAULTS="$T/nope" run_proxmox_check > /dev/null
    grep -q "^WARN	.*firewall is off on node n1" "$FINDINGS_FILE"
    grep -q "^WARN	.*accepts every client address" "$FINDINGS_FILE"
}

@test "proxmox: API paths without an answer are INFO, never a finding or an OK" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/plugins/proxmox.sh"
    _pve_stub
    ss() { printf 'h\nLISTEN 0 0 *:8006 *:*\n'; }
    _pve_file /access/users '[{"userid":"root@pam","enable":1,"realm-type":"pam"}]'
    _pve_file /cluster/status '[{"type":"node","name":"n1","local":1}]'
    _pve_file /nodes/n1/lxc '[{"vmid":103,"name":"dns"}]'
    _pve_file /nodes/n1/apt/repositories '{"standard-repos":[{"handle":"enterprise","name":"Enterprise","status":1}]}'
    ANZEN_PVEPROXY_DEFAULTS="$T/nope" run_proxmox_check > /dev/null
    [ "$(grep -cE "^(FAIL|WARN|OK)	" "$FINDINGS_FILE")" -eq 0 ]
    [ "$(grep -c "^INFO	.*Could not read" "$FINDINGS_FILE")" -eq 5 ]
}
