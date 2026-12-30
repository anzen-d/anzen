#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_ssh.bats — Tests for lib/checks/ssh.sh
# run_ssh_check runs for real; only `sshd -T` (the effective config) is faked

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
    source "$ANZEN_DIR/lib/checks/ssh.sh"
    # A hardened effective config; each test changes one line
    SAFE=$'port 2222\npermitrootlogin no\npasswordauthentication no\npermitemptypasswords no
x11forwarding no\nmaxauthtries 3\nallowtcpforwarding no\npermittunnel no\nlogingracetime 30
clientaliveinterval 300\nusedns no\nallowusers alice'
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

# _check "key value" — run the real module with SAFE plus one changed line
_check() {
    local key=${1%% *}
    SSHD_T=$(grep -v "^$key " <<< "$SAFE"; echo "$1")
    # shellcheck disable=SC2329
    sshd() { printf '%s\n' "$SSHD_T"; }
    _priv() { "$@"; }
    run_ssh_check > /dev/null
}

@test "ssh: the hardened config has no FAIL" {
    _check "port 2222"
    ! grep -q "^FAIL" "$FINDINGS_FILE"
}

@test "ssh: PermitRootLogin yes is a FAIL, prohibit-password is OK" {
    _check "permitrootlogin yes"
    grep -q "^FAIL	SSH Configuration	PermitRootLogin: yes" "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    _check "permitrootlogin prohibit-password"
    grep -q "^OK	SSH Configuration	PermitRootLogin: prohibit-password (key-only root)" "$FINDINGS_FILE"
}

@test "ssh: PasswordAuthentication yes is a WARN with a remedy" {
    _check "passwordauthentication yes"
    grep -q "^WARN	SSH Configuration	PasswordAuthentication: yes.*PasswordAuthentication no" "$FINDINGS_FILE"
}

@test "ssh: PermitEmptyPasswords yes is a FAIL" {
    _check "permitemptypasswords yes"
    grep -q "^FAIL	SSH Configuration	PermitEmptyPasswords: yes" "$FINDINGS_FILE"
}

@test "ssh: MaxAuthTries above 4 is a WARN, 3 is OK" {
    _check "maxauthtries 6"
    grep -q "^WARN	SSH Configuration	MaxAuthTries: 6.*MaxAuthTries 4'" "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    _check "maxauthtries 3"
    grep -q "^OK	SSH Configuration	MaxAuthTries: 3" "$FINDINGS_FILE"
}

@test "ssh: X11Forwarding yes is a WARN" {
    _check "x11forwarding yes"
    grep -q "^WARN	SSH Configuration	X11Forwarding: yes" "$FINDINGS_FILE"
}

@test "ssh: weak ciphers are a FAIL" {
    SAFE+=$'\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256'
    _check "ciphers aes128-ctr,3des-cbc"
    grep -q "^FAIL	SSH Configuration	Weak ciphers in SSH config" "$FINDINGS_FILE"
}

@test "ssh: the weak cipher remedy keeps the other OpenSSH defaults" {
    SAFE+=$'\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256'
    _check "ciphers aes128-ctr,3des-cbc"
    grep "Weak ciphers in SSH config" "$FINDINGS_FILE" | grep -qF "1i Ciphers -3des-cbc,"
}

@test "ssh: OpenSSH default algorithms are INFO and no remedy pins them" {
    _check "port 2222"
    grep -q "^INFO	SSH Configuration	Ciphers/MACs/KexAlgorithms not explicitly set" "$FINDINGS_FILE"
    [ "$(grep -c "1i KexAlgorithms" "$FINDINGS_FILE")" -eq 0 ]
}

@test "ssh: OpenSSH default MACs are no WARN, md5 and -96 MACs are" {
    SAFE+=$'\nciphers aes128-ctr\nkexalgorithms curve25519-sha256'
    _check "macs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1"
    [ "$(grep -c "weak MACs" "$FINDINGS_FILE")" -eq 0 ]
    for m in hmac-md5 hmac-sha1-96; do
        : > "$FINDINGS_FILE"
        _check "macs hmac-sha2-256,$m"
        grep -q "^WARN	SSH Configuration	Potentially weak MACs: hmac-sha2-256,$m" "$FINDINGS_FILE"
    done
}

@test "_ssh_val uses sshd -T over raw file when available" {
    # sshd -T correctly reflects effective defaults even for commented settings
    # This test verifies _ssh_val prefers compiled output
    run bash -c "
        ANZEN_DIR='$ANZEN_DIR' FINDINGS_FILE='$FINDINGS_FILE'
        NO_COLOR=true QUIET=true
        export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
        source '$ANZEN_DIR/lib/output.sh'
        source '$ANZEN_DIR/lib/utils.sh'
        source '$ANZEN_DIR/lib/checks/ssh.sh'
        # Simulate sshd -T returning 'permitrootlogin prohibit-password'
        _priv() { echo 'permitrootlogin prohibit-password'; }
        val=\$(_ssh_val PermitRootLogin)
        echo \"\$val\"
    "
    [[ "$output" == *"prohibit-password"* ]]
}

@test "AllowUsers remedy never suggests root (would lock everyone out)" {
    for who in root alice; do
        : > "$FINDINGS_FILE"
        SUDO_USER=$who bash -c "
            ANZEN_DIR='$ANZEN_DIR' FINDINGS_FILE='$FINDINGS_FILE' NO_COLOR=true QUIET=true
            source '$ANZEN_DIR/lib/output.sh'; source '$ANZEN_DIR/lib/utils.sh'
            source '$ANZEN_DIR/lib/checks/ssh.sh'
            # sshd -T with no AllowUsers/AllowGroups; sshd itself 'installed'
            _priv() { printf 'permitrootlogin no\npasswordauthentication no\n'; }
            command() { [ \"\$2\" = sshd ] && return 0; builtin command \"\$@\"; }
            run_ssh_check >/dev/null
        "
        line=$(grep "AllowUsers/AllowGroups not set" "$FINDINGS_FILE")
        if [ "$who" = root ]; then [[ "$line" == *"# sed -i '1i AllowUsers <your-admin-user>'"* ]]
        else [[ "$line" == *"sed -i '1i AllowUsers alice'"* ]]; fi
    done
}

# ── SSHole (CVE-2026-123158) ──────────────────────────────────────────────────
# _sshole PKGVER "sshd -T lines" "shadow lines" — musl sshd with an Alpine package
_sshole() {
    APKVER=$1 SSHD_T=$2
    printf '%s\n' "$3" > "$BATS_TEST_TMPDIR/shadow"
    : > "$BATS_TEST_TMPDIR/log"
    [ -n "${4:-}" ] && printf '%s\n' "$4" > "$BATS_TEST_TMPDIR/log"
    # shellcheck disable=SC2329
    sshd() { printf '%s\n' "$SSHD_T"; }
    # shellcheck disable=SC2329
    ldd() { echo "	/lib/ld-musl-x86_64.so.1 (0x7e53e7187000)"; }
    # shellcheck disable=SC2329
    apk() {
        case "$1 $2" in
            "info -e") [ "$4" = openssh-server ] && echo "openssh-server-$APKVER" ;;
            "version -t") [ "$(printf '%s\n' "$3" "$4" | sort -V | head -1)" = "$3" ] && [ "$3" != "$4" ] && echo "<" || echo ">" ;;
        esac
    }
    _priv() { "$@"; }
    _SSHD_T_CACHE=""
    section "SSH Configuration" > /dev/null
    ANZEN_SHADOW="$BATS_TEST_TMPDIR/shadow" ANZEN_AUTH_LOGS="$BATS_TEST_TMPDIR/log" _ssh_sshole_check
}

@test "ssh: SSHole is a FAIL on an unfixed musl sshd with a passwordless and a hashed account" {
    _sshole 10.0_p1-r10 "passwordauthentication yes" $'root:*::0:::::\nalice:$6$salt$hash:1::::::\nbob:!:1::::::'
    grep -q $'^FAIL\tSSH Configuration\tOpenSSH password bypass SSHole (CVE-2026-123158).*no password set (1)' "$FINDINGS_FILE"
    grep -q 'apk upgrade -U openssh && rc-service sshd restart' "$FINDINGS_FILE"
}

@test "ssh: SSHole fixed package, PAM, password logins off and harmless accounts are not a FAIL" {
    _sshole 10.0_p1-r11 "passwordauthentication yes" $'root:*::0:::::\nalice:$6$salt$hash:1::::::'
    grep -q $'^OK\t.*OpenSSH has the SSHole fix' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    _sshole 10.0_p1-r10 $'usepam yes\npasswordauthentication yes' $'root:*::0:::::\nalice:$6$salt$hash:1::::::'
    [ ! -s "$FINDINGS_FILE" ]
    _sshole 10.0_p1-r10 "passwordauthentication no" $'root:*::0:::::\nalice:$6$salt$hash:1::::::'
    grep -q $'^INFO\t.*lacks the SSHole fix.*PasswordAuthentication is off' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    # Locked with "!" only, no "*" account
    _sshole 9.7_p1-r5 "passwordauthentication yes" $'root:!::0:::::\nalice:$6$salt$hash:1::::::'
    grep -q $'^WARN\t.*lacks the SSHole fix.*not exploitable with the current accounts' "$FINDINGS_FILE"
    ! grep -q "^FAIL" "$FINDINGS_FILE"
}

@test "ssh: SSHole exploitation sign in the auth log is a FAIL even after the fix" {
    _sshole 10.0_p1-r11 "passwordauthentication yes" $'root:*::0:::::\nalice:$6$salt$hash:1::::::' \
        $'Nov  6 03:12:01 box auth.info sshd-session[4242]: Accepted password for root from 203.0.113.7 port 51234 ssh2\nNov  6 03:13:01 box auth.info sshd-session[4250]: Accepted password for alice from 203.0.113.7 port 51240 ssh2'
    grep -q $'^FAIL\t.*Password login accepted for accounts that have no password (1)' "$FINDINGS_FILE"
    grep -q 'accounts: root —' "$FINDINGS_FILE"
}

@test "ssh: SSHole on musl without apk compares the upstream version; glibc is skipped" {
    printf 'root:*::0:::::\nalice:$6$salt$hash:1::::::\n' > "$BATS_TEST_TMPDIR/shadow"
    # shellcheck disable=SC2329
    sshd() { [ "$1" = "-V" ] && echo "OpenSSH_${SSHV}, OpenSSL 3.5.9" >&2; echo "passwordauthentication yes"; }
    # shellcheck disable=SC2329
    ldd() { echo "	/lib/ld-musl-aarch64.so.1 (0x1)"; }
    _priv() { "$@"; }
    command -v apk && skip "apk on this machine"
    _go() { : > "$FINDINGS_FILE"; _SSHD_T_CACHE=""; ANZEN_SHADOW="$BATS_TEST_TMPDIR/shadow" ANZEN_AUTH_LOGS=/nonexistent _ssh_sshole_check; }
    SSHV=10.6p1 _go; grep -q "^FAIL" "$FINDINGS_FILE"
    SSHV=9.9p2  _go; grep -q "^FAIL" "$FINDINGS_FILE"
    SSHV=10.6p2 _go; grep -q "^OK" "$FINDINGS_FILE"
    SSHV=11.0p1 _go; grep -q "^OK" "$FINDINGS_FILE"
    # shellcheck disable=SC2329
    ldd() { echo "	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x1)"; }
    SSHV=9.6p1 _go; [ ! -s "$FINDINGS_FILE" ]
}

@test "ssh: SSHole inside a running container is reported with the container name" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/runtimes/oci.sh"
    # shellcheck disable=SC2329
    docker() {
        case "$1" in
            ps) printf 'c1 web\nc2 db\n' ;;
            top) [ "$2" = c1 ] && echo "root 1 0 sshd: /usr/sbin/sshd -D [listener]" || echo "postgres 1 0 postgres" ;;
            exec)
                shift 4   # exec -u 0 ID
                case "$*" in
                    "sh -c command -v sshd") echo /usr/sbin/sshd ;;
                    "sh -c command -v apk") echo /sbin/apk ;;
                    "sshd -T") echo "passwordauthentication $CPW" ;;
                    "ldd /usr/sbin/sshd") echo "	/lib/ld-musl-x86_64.so.1 (0x1)" ;;
                    "apk info -e -v openssh-server") echo "openssh-server-$CVER" ;;
                    "apk info -e -v"*) return 1 ;;
                    "apk version -t"*) [ "$4" != "$5" ] && [ "$(printf '%s\n' "$4" "$5" | sort -V | head -1)" = "$4" ] && echo "<" || echo ">" ;;
                    "cat /etc/shadow") printf 'root:*::0:::::\ngit:$6$salt$hash:1::::::\n' ;;
                esac ;;
        esac
    }
    section "Container Security" > /dev/null
    CVER=9.7_p1-r5 CPW=yes _oci_sshole_checks docker > /dev/null
    grep -q $'^FAIL\tContainer Security\tContainer web: OpenSSH password bypass SSHole (CVE-2026-123158).*no password set (1)' "$FINDINGS_FILE"
    grep -q 'pull or rebuild the image of web' "$FINDINGS_FILE"
    [ "$(grep -c 'Container db' "$FINDINGS_FILE")" -eq 0 ]
    grep -q $'^INFO\t.*Containers running an SSH server: 1' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    CVER=9.7_p1-r5 CPW=no _oci_sshole_checks docker > /dev/null
    grep -q $'^INFO\t.*Container web: OpenSSH lacks the SSHole fix.*PasswordAuthentication is off' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    CVER=9.7_p1-r6 CPW=yes _oci_sshole_checks docker > /dev/null
    grep -q $'^OK\t.*Container web: OpenSSH has the SSHole fix' "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    SSHOLE_SCAN_CONTAINERS=false CVER=9.7_p1-r5 CPW=yes _oci_sshole_checks docker > /dev/null
    [ ! -s "$FINDINGS_FILE" ]
}

# ── sshd -T does not work: the files are read ────────────────────────────────

# _from_files — run the module on $BATS_TEST_TMPDIR/sshd_config
_from_files() {
    # shellcheck disable=SC2329
    sshd() { return 1; }
    _priv() { "$@"; }
    ANZEN_SSHD_CONFIG="$BATS_TEST_TMPDIR/sshd_config" run_ssh_check > /dev/null
}

@test "ssh files: the first value wins, Include counts where it stands, Match does not count" {
    local d="$BATS_TEST_TMPDIR"
    printf 'PermitRootLogin yes\nPermitEmptyPasswords=yes\n' > "$d/10.conf"
    printf 'PermitRootLogin no\nMatch User bob\n  X11Forwarding no\n' > "$d/50.conf"
    printf '# x\nInclude "%s/*.conf"\nPermitRootLogin no\nX11Forwarding yes\nMatch User backup\n    PasswordAuthentication no\n' "$d" > "$d/sshd_config"
    _from_files
    grep -q "^FAIL	SSH Configuration	PermitRootLogin: yes" "$FINDINGS_FILE"
    grep -q "^FAIL	SSH Configuration	PermitEmptyPasswords: yes" "$FINDINGS_FILE"
    grep -q "^WARN	SSH Configuration	X11Forwarding: yes" "$FINDINGS_FILE"
    grep -q "^WARN	SSH Configuration	PasswordAuthentication: yes" "$FINDINGS_FILE"
}

@test "ssh files: OpenSSH defaults are used for what is not set" {
    printf 'Port 2222\nInclude %s/sshd_config\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/sshd_config"
    _from_files
    grep -q "^OK	SSH Configuration	PermitRootLogin: prohibit-password" "$FINDINGS_FILE"
    grep -q "^OK	SSH Configuration	UseDNS: no" "$FINDINGS_FILE"
}

@test "ssh files: times with a unit do not stop the audit" {
    printf 'LoginGraceTime 2m\nClientAliveInterval 1h30m\n' > "$BATS_TEST_TMPDIR/sshd_config"
    _from_files
    grep -q "^WARN	SSH Configuration	LoginGraceTime: 120s" "$FINDINGS_FILE"
    grep -q "^WARN	SSH Configuration	ClientAliveInterval: 5400s" "$FINDINGS_FILE"
    grep -q "AllowUsers/AllowGroups not set" "$FINDINGS_FILE"
}

@test "ssh files: a drop-in that cannot be read is an error, not the defaults" {
    printf 'Include %s/d/*.conf\nPasswordAuthentication no\n' "$BATS_TEST_TMPDIR" > "$BATS_TEST_TMPDIR/sshd_config"
    # shellcheck disable=SC2329
    [() { if [[ "$1 $2" == "-r $BATS_TEST_TMPDIR/d/50.conf" ]]; then return 1; fi; builtin [ "$@"; }
    mkdir "$BATS_TEST_TMPDIR/d"; echo 'PasswordAuthentication yes' > "$BATS_TEST_TMPDIR/d/50.conf"
    _from_files
    unset -f [
    grep -q "^WARN	SSH Configuration	Could not read the SSH settings" "$FINDINGS_FILE"
    ! grep -q "PasswordAuthentication: no" "$FINDINGS_FILE"
}

@test "ssh: LoginGraceTime 0 has no limit and is a WARN" {
    _check "logingracetime 0"
    grep -q "^WARN	SSH Configuration	LoginGraceTime: 0" "$FINDINGS_FILE"
}
