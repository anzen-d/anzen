#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_host.bats — host checks on other distributions, without root,
# with a missing tool, and on files that anzen did not expect. The real
# run_<module>_check runs; commands and /etc are stand-ins

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    T="$BATS_TEST_TMPDIR"
    FINDINGS_FILE="$T/findings"; : > "$FINDINGS_FILE"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/utils.sh"
    ANZEN_ETC="$T/etc"
    mkdir -p "$T/etc/pam.d" "$T/etc/security" "$T/etc/sudoers.d"
    printf 'root:x:0:0::/root:/bin/bash\n' > "$T/etc/passwd"
    printf 'root:*:19000::::::\n' > "$T/etc/shadow"
}

# _run MODULE — source it, then run it. Stubs that replace a helper of the
# module go between the two, so a test can also do the steps itself
_run() {
    # shellcheck disable=SC1090
    source "$ANZEN_DIR/lib/checks/$1.sh"
    "run_$1_check" > /dev/null 2> "$T/stderr" || true
}
_has() { grep -qE "$1" "$FINDINGS_FILE" || { cat "$FINDINGS_FILE"; return 1; }; }
_hasnt() { ! grep -E "$1" "$FINDINGS_FILE"; }

# ── users ────────────────────────────────────────────────────────────────────

# _sudo — alice has RULES, root has all rights
_sudo() {
    printf 'root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n' > "$T/etc/passwd"
    _priv() { "$@"; }
    _invoking_user() { echo "${WHO:-root}"; }
    # shellcheck disable=SC2329
    sudo() {
        if [ "${*: -1}" = alice ]; then printf '%s\n' "$RULES"
        else printf 'User root may run the following commands on host:\n    (ALL : ALL) ALL\n'; fi
    }
}

@test "users: from cron, a NOPASSWD rule of another user is found" {
    [ "$EUID" -eq 0 ] || skip "needs root"
    _sudo; RULES='    (ALL) NOPASSWD: ALL' _run users
    _has '^FAIL	Users & Sudo	NOPASSWD: ALL'
    _has 'visudo  # remove the NOPASSWD:ALL line for alice$'
}

@test "users: !authenticate is passwordless sudo" {
    [ "$EUID" -eq 0 ] || skip "needs root"
    _sudo; RULES=$'Matching Defaults entries for alice on host:\n    env_reset, !authenticate\n\nUser alice may run the following commands on host:\n    (ALL) ALL' _run users
    _has '^FAIL	Users & Sudo	NOPASSWD: ALL'
}

@test "users: Defaults !syslog is not sudo logging" {
    printf 'Defaults !syslog\n' > "$T/etc/sudoers"
    _run users; _has 'WARN	Users & Sudo	Sudo logging not configured'
    : > "$FINDINGS_FILE"; printf 'Defaults !syslog, logfile=/var/log/sudo.log\n' > "$T/etc/sudoers"
    _run users; _has 'OK	Users & Sudo	Sudo logging is configured'
}

@test "users: a locked password is not an empty one, an empty root password is" {
    _priv() { "$@"; }
    printf 'root:x:0:0::/root:/bin/bash\ncloud:x:1000:1000::/home/cloud:/bin/bash\n' > "$T/etc/passwd"
    printf 'root:*:19000::::::\ncloud:!:19000::::::\n' > "$T/etc/shadow"
    _run users; _has 'OK	Users & Sudo	No human accounts with empty'
    : > "$FINDINGS_FILE"; printf 'root::19000::::::\ncloud:!:19000::::::\n' > "$T/etc/shadow"
    _run users; _has 'FAIL	Users & Sudo	Human accounts with no/locked password: root	'
}

@test "users: a shadow file that cannot be read is no FAIL and no OK" {
    _priv() { case $1 in cat|test) return 1 ;; esac; "$@"; }
    _run users
    _has 'WARN	Users & Sudo	Could not look for empty passwords'
    _hasnt 'no/locked|No human accounts with'
}

@test "users: numbers with a comment or a minus sign do not stop the audit" {
    printf 'PASS_MAX_DAYS\t-1\n' > "$T/etc/login.defs"
    printf 'minlen = 14 # policy\n' > "$T/etc/security/pwquality.conf"
    printf 'deny = 5 # policy\n' > "$T/etc/security/faillock.conf"
    printf 'auth required pam_faillock.so preauth\n' > "$T/etc/pam.d/common-auth"
    _run users
    _has 'WARN	Users & Sudo	PASS_MAX_DAYS=-1'
    _has 'OK	Users & Sudo	Password minimum length: 14'
    _has 'OK	PAM Account Lockout	pam_faillock configured \(deny after 5'
}

@test "users: minlen in pwquality.conf.d counts" {
    printf '# minlen = 8\n' > "$T/etc/security/pwquality.conf"
    mkdir "$T/etc/security/pwquality.conf.d"; echo 'minlen=14' > "$T/etc/security/pwquality.conf.d/50-len.conf"
    _run users; _has 'OK	Users & Sudo	Password minimum length: 14'
}

@test "users: faillock.conf without the PAM module, or in a comment, locks nobody out" {
    printf 'deny = 5\n' > "$T/etc/security/faillock.conf"
    printf '# auth required pam_tally2.so deny=5\n' > "$T/etc/pam.d/login"
    _run users; _has 'WARN	PAM Account Lockout	No PAM account lockout'
}

# ── logins ───────────────────────────────────────────────────────────────────

@test "logins: without root nothing is called empty or clean" {
    printf 'alice:x:1000:1000::/home/alice:/bin/bash\n' >> "$T/etc/passwd"
    # shellcheck disable=SC2329
    id() { echo 1000; }
    _priv() { case $1 in id) id ;; journalctl) echo '-- No entries --' ;; *) return 1 ;; esac; }
    _run logins
    _has 'INFO	Cron Jobs	Root crontab not checked'
    _has 'INFO	Recent Logins	Failed login attempts not counted'
    _has 'INFO	Account Expiry	Accounts with password that never expires: not checked'
    _hasnt '^OK	(Cron Jobs|Recent Logins|Account Expiry)'
}

@test "logins: password expiry is read without chage" {
    printf 'alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\nsvc:x:1002:1002::/:/usr/sbin/nologin\n' >> "$T/etc/passwd"
    printf 'alice:$6$x:19000:0:99999:7:::\nbob:$6$x:19000:0:90:7:::\nsvc:!:19000:0:99999:7:::\n' >> "$T/etc/shadow"
    _priv() { case $1 in cat|id) "$@" ;; *) return 1 ;; esac; }
    _run logins
    _has 'WARN	Account Expiry	Accounts with password that never expires: alice	'
}

# ── files ────────────────────────────────────────────────────────────────────

@test "files: a file name with a line break is one finding, with its own path" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/files.sh"
    mkdir -p "$T/x"$'\n'; local bad="$T/x"$'\n'"/tmp"; touch "$bad"; chmod 666 "$bad"
    # shellcheck disable=SC2329
    find() { [ "$1" != / ] || printf '%s\0' "$bad"; }
    ANZEN_MOUNTS=/dev/null run_files_check > /dev/null || true
    [ "$(grep -c 'World-writable file' "$FINDINGS_FILE")" -eq 1 ]
    _hasnt 'chmod o-w /tmp'
}

@test "files: other file systems of the system tree are searched, data disks are named" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/files.sh"
    printf '/dev/a / ext4 rw 0 0\n/dev/b /home btrfs rw 0 0\n/dev/b /var btrfs rw 0 0\n/dev/c /mnt/my\\040disk xfs rw 0 0\nnas:/x /srv nfs4 rw 0 0\n/dev/d /var/lib/docker/v ext4 rw 0 0\n' > "$T/mounts"
    # shellcheck disable=SC2329
    stat() { case "$*" in "-c %d /") echo 1 ;; "-c %d /home") echo 2 ;; "-c %d /var") echo 3 ;; "-c %d "*) echo 9 ;; *) command stat "$@" ;; esac; }
    # shellcheck disable=SC2329
    [() { if [[ "$1" == -d && "$2" == "/mnt/my disk" ]]; then return 0; fi; builtin [ "$@"; }
    # shellcheck disable=SC2329
    find() { if [[ "$1" == / ]]; then echo "$1 $2 $3 $4" > "$T/roots"; fi; }
    ANZEN_MOUNTS="$T/mounts" run_files_check > /dev/null || true
    unset -f [ find stat
    [ "$(cat "$T/roots")" = "/ /home /var -xdev" ]
    _has 'INFO	World-Writable Files	Other file systems not searched.*: /mnt/my disk	'
}

@test "files: SUID on a shell in a system path or a copy of su in a home is found" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/files.sh"
    mkdir -p "$T/usr/bin" "$T/home/bob" "$T/chroot/bin"
    local f all=("$T/usr/bin/find" "$T/usr/bin/newprog" "$T/home/bob/su" "$T/home/bob/cat" "$T/chroot/bin/su")
    for f in "${all[@]}"; do touch "$f"; chmod 4755 "$f"; done
    _SYSTEM_PATHS="^$T/usr/bin/"
    # shellcheck disable=SC2329
    find() { [ "$1" != / ] || printf '%s\0' "${all[@]}"; }
    ANZEN_MOUNTS=/dev/null run_files_check > /dev/null || true
    [ "$(grep -o 'SGID binary: [^	]*' "$FINDINGS_FILE" | sed "s|.*$T||" | tr '\n' ' ')" = "/usr/bin/find /home/bob/su /home/bob/cat " ]
}

@test "files: a system file that another user owns is a FAIL" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/files.sh"
    # shellcheck disable=SC2329
    stat() { [[ "$*" == *"%U:%G /etc/passwd" ]] && { echo "644 bob:bob"; return; }; command stat "$@"; }
    # shellcheck disable=SC2329
    find() { :; }
    ANZEN_MOUNTS=/dev/null run_files_check > /dev/null || true
    _has 'FAIL	File Permissions	/etc/passwd — 644 bob:bob \(expected 644 root or stricter\)	'
}

# ── kernel, modules ──────────────────────────────────────────────────────────

# _conf FAMILY INTERFACE KEY VALUE FORWARDING
_conf() {
    mkdir -p "$T/proc/sys/net/$1/conf/$2"
    echo "$4" > "$T/proc/sys/net/$1/conf/$2/$3"; echo "$5" > "$T/proc/sys/net/$1/conf/$2/forwarding"
}

@test "kernel: redirects are on for an interface although conf.all is 0" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/kernel.sh"
    _sysctl() { case $1 in *redirects) echo 0 ;; esac; }
    _conf ipv4 eth0 accept_redirects 1 0; _conf ipv4 br0 send_redirects 1 1; _conf ipv6 eth0 accept_redirects 0 0
    ANZEN_PROC="$T/proc" run_kernel_check > /dev/null || true
    _has '^WARN	[^	]*	ICMP redirects \(IPv4\) accepted by single interfaces'
    _has '^WARN	[^	]*	Sending ICMP redirects enabled on single interfaces'
    _hasnt '^WARN	[^	]*	ICMP redirects \(IPv6\)'
    # A router ignores redirects when conf.all is 0, a host sends none
    : > "$FINDINGS_FILE"
    _conf ipv4 eth0 accept_redirects 1 1; _conf ipv4 br0 send_redirects 1 0
    ANZEN_PROC="$T/proc" run_kernel_check > /dev/null || true
    _hasnt '^WARN	[^	]*	(Sending )?ICMP redirects'
}

@test "kernel: AppArmor without a profile in enforce mode is a WARN" {
    # shellcheck disable=SC2329
    aa-status() { [ "$1" = --enabled ] || printf '%s\n' '40 profiles are loaded.' "$ENF profiles are in enforce mode."; }
    ENF=0 _run kernel; _has '^WARN	MAC Framework.*AppArmor is on, but no profile'
    : > "$FINDINGS_FILE"; ENF=12 _run kernel; _has '^OK	MAC Framework.*AppArmor enabled \(40 profiles, 12 enforcing\)'
}

@test "modules: an install line blocks a module, a longer name does not" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/modules.sh"
    mkdir "$T/modprobe"; export ANZEN_MODPROBE_DIRS="$T/modprobe"
    printf 'install usb-storage /bin/false\nblacklist rds_tcp\ninstall tipc /usr/bin/true # no\nblacklist sctp\n' > "$T/modprobe/a.conf"
    _modprobe_blocked usb-storage; _modprobe_blocked usb_storage; _modprobe_blocked tipc; _modprobe_blocked sctp
    ! _modprobe_blocked rds || false
    ! _modprobe_blocked dccp || false
}

@test "modules: a kernel without kexec is no WARN" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/modules.sh"
    _sysctl() { return 1; }
    run_modules_check > /dev/null 2>&1 || true
    _has '^INFO	[^	]*	kexec: not available'
    _hasnt 'kexec loading not disabled'
}

# ── PATH, compilers, drift ───────────────────────────────────────────────────

@test "path: an empty entry at the end and a relative entry are found" {
    # shellcheck disable=SC2329
    sudo() { return 1; }
    _ANZEN_PATH="/usr/bin:tools/bin:" _run path_check
    _has '^FAIL	[^	]*	Empty entry'
    _has '^FAIL	[^	]*	Current directory is searched through a relative PATH entry: tools/bin'
}

@test "path: the remedy never takes the SUID bit from a program" {
    [ "$EUID" -eq 0 ] || skip "needs root"
    # shellcheck disable=SC2329
    sudo() { return 1; }
    mkdir "$T/bin"; ln -s bin "$T/link"; touch "$T/bin/at" "$T/bin/tool"; chown 1 "$T/bin/at" "$T/bin/tool"; chmod 6755 "$T/bin/at"
    _ANZEN_PATH="$T/link" _run path_check
    [ "$(grep -c 'Non-root owned binary' "$FINDINGS_FILE")" -eq 2 ]
    _has 'link/at .*	# a SUID or SGID program'
    _has 'link/tool .*	chown root:root '
}

@test "compiler: the remedy is advice, the names are not package names" {
    # shellcheck disable=SC2329
    gcc() { :; }
    OS_FAMILY=debian _run compiler
    _has 'Compiler/build tools found: .*gcc.*	# '
}

@test "drift: a key without a line end and an account without a shell are seen" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/drift.sh"
    mkdir -p "$T/home/.ssh"; printf 'ssh-ed25519 AAAA one\nssh-ed25519 BBBB two' > "$T/home/.ssh/authorized_keys"
    printf 'eve:x:0:0::%s:' "$T/home" > "$T/etc/passwd"
    _drift_collect > "$T/state" 2>/dev/null || true
    [ "$(grep -c '^authkey	eve' "$T/state")" -eq 2 ]
    grep -q '^uid0	eve' "$T/state"; grep -q '^user	eve' "$T/state"
}

@test "drift: no room for the state is an error, and the old state stays" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/drift.sh"
    _drift_collect() { :; }
    mkdir "$T/state"; printf 'user	root	0\n' > "$T/state/drift.tsv"
    # shellcheck disable=SC2034
    DRIFT_STATE_DIR="$T/state"
    run_drift_check > /dev/null 2>&1 || true
    _has '^WARN	[^	]*	No new accounts, keys or files could be looked for'
    [ "$(cat "$T/state/drift.tsv")" = "user	root	0" ]
}

# ── distribution, services ───────────────────────────────────────────────────

@test "os: a derivative takes the family from ID_LIKE" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/os_detect.sh"
    printf 'ID=nobara\nID_LIKE="rhel centos fedora"\n' > "$T/etc/os-release"; detect_os; [ "$OS_FAMILY" = rhel ]
    printf 'ID=example\nID_LIKE="myos debian"\n' > "$T/etc/os-release"; detect_os; [ "$OS_FAMILY" = debian ]
    printf 'ID=opensuse-example\nID_LIKE="opensuse suse"\n' > "$T/etc/os-release"; detect_os; [ "$OS_FAMILY" = suse ]
    printf 'ID=example\n' > "$T/etc/os-release"; detect_os; [ "$OS_FAMILY" = other ]
}

@test "os: the sbin directories are searched, path_check still sees the old PATH" {
    run env PATH=/usr/bin:/bin bash -c 'source "$1"; echo "$PATH|$_ANZEN_PATH"' _ "$ANZEN_DIR/lib/os_detect.sh"
    [ "$output" = "/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin|/usr/bin:/bin" ]
}

@test "auditd: without systemctl the state comes from rc-service" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/os_detect.sh"
    command() { case "$2" in systemctl) return 1 ;; auditctl|rc-service) return 0 ;; *) builtin command "$@" ;; esac; }
    # shellcheck disable=SC2329
    systemctl() { return 127; }
    # shellcheck disable=SC2329
    auditctl() { :; }
    # shellcheck disable=SC2329
    rc-service() { case "$1" in auditd|ntpd) return 0 ;; *) return 1 ;; esac; }
    _run auditd
    _has '^OK	[^	]*	auditd is running'; _has '^OK	[^	]*	ntpd active'
    _hasnt 'No NTP service'
}

@test "auditd: a container has no clock of its own" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/auditd.sh"
    _svc_state() { echo inactive; return 1; }
    command() { case "$2" in chronyc|ntpq) return 1 ;; *) builtin command "$@" ;; esac; }
    _in_container() { return 0; }; run_auditd_check > /dev/null 2>&1 || true; _hasnt 'No NTP service'
    _in_container() { return 1; }; run_auditd_check > /dev/null 2>&1 || true; _has '^FAIL	[^	]*	No NTP service'
}

@test "services: pg_hba trust is found with a comment behind it and in the second cluster" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/services.sh"
    # shellcheck disable=SC2329
    ss() { printf 'h\nLISTEN 0 0 127.0.0.1:5432 *:*\n'; }
    mkdir -p "$T/pg/14" "$T/pg/16"; export ANZEN_PG_DIRS="$T/pg"
    printf 'local all all peer\n# host all all all trust\n' > "$T/pg/14/pg_hba.conf"; cp "$T/pg/14/pg_hba.conf" "$T/pg/16/"
    run_services_check > /dev/null 2>&1 || true; _hasnt "pg_hba.conf: 'trust'"
    printf 'host all all 0.0.0.0/0 trust  # for now\n' >> "$T/pg/16/pg_hba.conf"
    run_services_check > /dev/null 2>&1 || true; _has "^FAIL	[^	]*	pg_hba.conf: 'trust' auth"
}

@test "services: a Samba path with 'public' in it is no guest access" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/services.sh"
    # shellcheck disable=SC2329
    ss() { printf 'h\nLISTEN 0 0 0.0.0.0:445 *:*\n'; }
    # shellcheck disable=SC2329
    testparm() { printf '[public]\n\tpath = /srv/public\n%s' "$GUEST_LINE"; }
    _priv() { "$@"; }
    GUEST_LINE='' run_services_check > /dev/null 2>&1 || true; _hasnt '^(FAIL|WARN)	[^	]*	[^	]*[Gg]uest'
    GUEST_LINE=$'\tguest ok = Yes\n' run_services_check > /dev/null 2>&1 || true; _has '^(FAIL|WARN)	[^	]*	[^	]*[Gg]uest'
}

# ── system ───────────────────────────────────────────────────────────────────

@test "system: only Debian has a marker file for a reboot" {
    export ANZEN_BOOT_DIR="$T/boot" OFFLINE=true; mkdir "$T/boot"
    OS_FAMILY=rhel _run system; _hasnt '	No reboot required'; _hasnt 'Running kernel is current'
    touch "$T/boot/vmlinuz-99.0.0-1.el9.x86_64" "$T/boot/vmlinuz-0-rescue-0123"
    OS_FAMILY=rhel _run system; _has '^WARN	[^	]*	Running kernel .* reboot needed'
}

@test "system: Arch and Alpine compare the module directories" {
    export ANZEN_MODULES_DIR="$T/mod" OFFLINE=true; mkdir -p "$T/mod/$(uname -r)" "$T/mod/99.0-arch1"
    OS_FAMILY=arch _run system; _has '^OK	[^	]*	Running kernel is current'
    : > "$FINDINGS_FILE"; rmdir "$T/mod/$(uname -r)"
    OS_FAMILY=alpine _run system; _has '^WARN	[^	]*	Running kernel .* reboot needed'
}

@test "system: disks are read from df -P, with spaces in the names" {
    # shellcheck disable=SC2329
    df() {
        [ "$1" = -hP ] || return 1   # BusyBox: unrecognized option --output
        printf '%s\n' 'Filesystem Size Used Available Capacity Mounted on' '/dev/sda1  9.8G  9.5G 0 97% /' \
            '//nas.example/my share 1.0T 100G 900G 10% /mnt/my share' 'tmpfs 1G 1G 0 100% /run'
    }
    OFFLINE=true _run system
    _has '^FAIL	[^	]*	Disk /: 97% used \(9.5G / 9.8G\)'
    _has '^OK	[^	]*	Disk /mnt/my: 10% used \(100G / 1.0T\)'
    _hasnt 'Disk /run'
}

# ── packages, CVEs, secrets ──────────────────────────────────────────────────

@test "packages: apk and pacman without an index are not up to date" {
    # shellcheck disable=SC2329
    apk() { echo 'WARNING: opening from cache https://example.com/main: No such file or directory' >&2; echo 'Installed: Available:'; }
    # shellcheck disable=SC2329
    pacman() { return 1; }
    export ANZEN_PACMAN_SYNC="$T/sync"
    OS_FAMILY=alpine _run packages; OS_FAMILY=arch _run packages
    [ "$(grep -c '^WARN	.*Could not check for package updates' "$FINDINGS_FILE")" -eq 2 ]
    _hasnt 'All packages up to date'
    # shellcheck disable=SC2329
    apk() { echo 'Installed: Available:'; }
    mkdir "$T/sync"; touch "$T/sync/core.db"
    OS_FAMILY=alpine _run packages; OS_FAMILY=arch _run packages
    [ "$(grep -c '^OK	.*All packages up to date' "$FINDINGS_FILE")" -eq 2 ]
}

@test "packages: unattended-upgrades is active only when apt starts it" {
    # shellcheck disable=SC2329
    apt-get() { :; }
    # shellcheck disable=SC2329
    dpkg-query() { echo "$PKG_STATE"; }
    # shellcheck disable=SC2329
    systemctl() { echo active; }
    # shellcheck disable=SC2329
    apt-config() { [ -z "$APT_V" ] || echo "APT::Periodic::Unattended-Upgrade \"$APT_V\";"; }
    PKG_STATE=installed APT_V=1 OS_FAMILY=debian _run packages; _has '^OK	[^	]*	unattended-upgrades is active'
    : > "$FINDINGS_FILE"
    PKG_STATE=installed APT_V=0 OS_FAMILY=debian _run packages; PKG_STATE=installed APT_V='' OS_FAMILY=debian _run packages
    [ "$(grep -c '^WARN	.*unattended-upgrades installed but not active' "$FINDINGS_FILE")" -eq 2 ]
    # dpkg-reconfigure would leave a file with "0" as it is
    eval "$(grep -m1 'installed but not active' "$FINDINGS_FILE" | cut -f5 | sed "s|/etc/apt/apt.conf.d|$T|g")"
    grep -qx 'APT::Periodic::Unattended-Upgrade "1";' "$T/20auto-upgrades"
    PKG_STATE=config-files APT_V=1 OS_FAMILY=debian _run packages; _has '^WARN	[^	]*	unattended-upgrades not installed'
}

@test "packages: DNF 5 has another package and timer for automatic updates" {
    # shellcheck disable=SC2329
    dnf() { :; }
    # shellcheck disable=SC2329
    rpm() { [ "$2" = dnf5-plugin-automatic ]; }
    # shellcheck disable=SC2329
    systemctl() { printf 'inactive\nactive\n'; return 3; }
    _priv() { "$@"; }
    OS_FAMILY=rhel _run packages; _has '^OK	[^	]*	dnf-automatic.timer active'
    _has '^OK	[^	]*	All packages up to date'
    # Without a repository dnf knows of no update, and its status is 0
    : > "$FINDINGS_FILE"
    # shellcheck disable=SC2329
    dnf() { [ "$1" != repolist ] || echo 'No repositories available'; }
    OS_FAMILY=rhel _run packages; _hasnt 'All packages up to date'; _has '^WARN	[^	]*	Could not check for package updates'
}

@test "secrets: values with an s and YAML values are found, variables are not" {
    mkdir "$T/conf"; export ANZEN_CONF_DIRS="$T/conf"
    printf '[db]\npassword=sssss\n' > "$T/conf/a.ini"
    printf 'db:\n  password: hunter2222\n' > "$T/conf/b.yml"
    _run secrets
    _has 'hardcoded secret in: .*/a.ini'; _has 'hardcoded secret in: .*/b.yml'
    rm "$T"/conf/*; : > "$FINDINGS_FILE"
    printf 'password = $DB_PASSWORD\n' > "$T/conf/a.ini"
    printf 'password: ${DB}\ntoken: "{{ vault_token }}"\nsecret: !vault |\nuse_password: false\npassword: ENC[AES256,x]\nforgot_password: "Forgot your password?"\nclient_secret: /run/secrets/x\n' > "$T/conf/b.yml"
    _run secrets
    _hasnt '^WARN	[^	]*	Possible hardcoded secret'
}

@test "secrets: a password behind many other files is found, no OK for a part of the files" {
    mkdir -p "$T/conf/a" "$T/conf/z"; export ANZEN_CONF_DIRS="$T/conf/a $T/conf/z"
    local i; for i in $(seq 1 80); do echo "color=red" > "$T/conf/a/$i.conf"; done
    printf 'db_password: "hunter2222"\n' > "$T/conf/z/my app.yaml"
    _run secrets
    _has 'hardcoded secret in: .*/z/my app.yaml'
    : > "$FINDINGS_FILE"
    ANZEN_CONF_CAP=50 _run secrets
    _hasnt 'No obvious hardcoded secrets'; _has '^INFO	[^	]*	Secrets searched only in the first 50 files'
}

@test "files: an unknown SUID program in /usr/local/bin is not part of the system" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/files.sh"
    [[ ! /usr/local/bin/oldtool =~ $_SYSTEM_PATHS && ! /usr/local/bin/oldtool =~ $_KNOWN_SUID ]]
    [[ /usr/bin/fusermount3 =~ $_SYSTEM_PATHS && /usr/local/bin/sudo =~ $_KNOWN_SUID ]]
}

@test "secrets: an SSH host key that everybody can read is found" {
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/secrets.sh"
    mkdir -p "$T/etc/ssh"; printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nMIIE\n' > "$T/etc/ssh/ssh_host_ed25519_key"
    chmod 644 "$T/etc/ssh/ssh_host_ed25519_key"
    _key_files | grep -qx "$T/etc/ssh/ssh_host_ed25519_key"
    chmod 600 "$T/etc/ssh/ssh_host_ed25519_key"
    ! grep -q ssh_host < <(_key_files) || false
}
