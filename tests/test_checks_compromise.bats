#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_compromise.bats — drift comparison and indicators of compromise

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/drift.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/compromise.sh"
    T="$BATS_TEST_TMPDIR"
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

@test "_drift_compare() reports new persistence, FAIL for root keys and UID 0" {
    k=$'\t'
    printf '%s\n' "user${k}alice${k}1000:/bin/bash" "uid0${k}root${k}-" "port${k}tcp all:22${k}sshd" \
        "suid${k}/usr/bin/passwd${k}aaa" "cron${k}/etc/cron.d/backup${k}111" | sort > "$T/old"
    printf '%s\n' "user${k}alice${k}1000:/bin/bash" "uid0${k}root${k}-" "uid0${k}toor${k}-" "port${k}tcp all:22${k}sshd" \
        "port${k}tcp all:31337${k}python3" "authkey${k}root 0123456789abcdef${k}ssh-ed25519 evil@box" \
        "suid${k}/usr/bin/passwd${k}bbb" "suid${k}/tmp/.x${k}ccc" "cron${k}/etc/cron.d/backup${k}222" \
        "unit${k}/etc/systemd/system/sysupdate.service${k}ddd" | sort > "$T/new"
    _drift_compare "$T/old" "$T/new"
    grep -q $'^FAIL\t.*New UID 0 account: toor' "$FINDINGS_FILE"
    grep -q $'^FAIL\t.*New SSH key for root: ssh-ed25519 evil@box' "$FINDINGS_FILE"
    grep -q $'^FAIL\t.*New SUID/SGID binary in a temp dir: /tmp/.x' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*New listening port: tcp all:31337 (python3)' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*New systemd unit: /etc/systemd/system/sysupdate.service' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*Changed since last run: /etc/cron.d/backup' "$FINDINGS_FILE"
    # A package update replacing a SUID binary is not a warning
    grep -q $'^INFO\t.*SUID/SGID binary updated: /usr/bin/passwd' "$FINDINGS_FILE"
    [ "$_DRIFT_CHANGES" -eq 7 ]
}

@test "_drift_compare() is quiet when nothing changed, and counts removals" {
    printf 'user\talice\t1000:/bin/bash\nport\ttcp all:80\tnginx\n' > "$T/old"
    printf 'user\talice\t1000:/bin/bash\n' > "$T/new"
    _drift_compare "$T/old" "$T/new"
    [ "$_DRIFT_CHANGES" -eq 0 ]
    grep -q '1 item(s) removed since last run' "$FINDINGS_FILE"
}

@test "compromise: preload, temp-dir and memfd processes, miners" {
    printf '# comment\n/lib/x86_64-linux-gnu/libevil.so\n' > "$T/preload"
    mkdir -p "$T/proc/101" "$T/proc/102" "$T/proc/103" "$T/proc/104"
    ln -s /tmp/.kworker "$T/proc/101/exe"; echo kworker > "$T/proc/101/comm"
    ln -s "/memfd:payload (deleted)" "$T/proc/102/exe"; echo sh > "$T/proc/102/comm"
    ln -s /usr/bin/xmrig "$T/proc/103/exe"; echo xmrig > "$T/proc/103/comm"
    ln -s "/usr/sbin/sshd (deleted)" "$T/proc/104/exe"; echo sshd > "$T/proc/104/comm"
    : > "$T/proc/modules"
    ANZEN_LD_SO_PRELOAD="$T/preload" ANZEN_PROC="$T/proc" run_compromise_check
    grep -q $'^FAIL\t.*preloads into every program: /lib/x86_64-linux-gnu/libevil.so' "$FINDINGS_FILE"
    grep -q $'^FAIL\t.*Process running from a temp dir: kworker (pid 101) /tmp/.kworker' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*Process running from memory (no file on disk): sh (pid 102)' "$FINDINGS_FILE"
    grep -q $'^FAIL\t.*Cryptominer process: xmrig (pid 103)' "$FINDINGS_FILE"
    grep -q $'^INFO\t.*1 process(es) still run a binary an update replaced — restart them: sshd' "$FINDINGS_FILE"
}

@test "compromise: a clean host is OK" {
    : > "$T/preload"; mkdir -p "$T/proc/1"; ln -s /usr/lib/systemd/systemd "$T/proc/1/exe"; echo systemd > "$T/proc/1/comm"
    : > "$T/proc/modules"
    ss() { :; }   # the CI image has none, and that is a WARN
    ANZEN_LD_SO_PRELOAD="$T/preload" ANZEN_PROC="$T/proc" run_compromise_check
    ! grep -qE $'^(FAIL|WARN)\t' "$FINDINGS_FILE"
}

@test "compromise: connection to a known malware server and loader files" {
    printf 'ip\t203.0.113.66\ttest-2026\texfiltration server\thttps://example.com/a\n' > "$T/ioc.tsv"
    mkdir -p "$T/src/app/.claude" "$T/src/site/.vscode" "$T/src/ok/.vscode" "$T/src/app/node_modules/.vscode"
    echo 'evil()' > "$T/src/app/.claude/setup.mjs"
    printf 'sha256\t%s\ttest-2026\tsetup.mjs (loader)\thttps://example.com/a\n' \
        "$(sha256sum "$T/src/app/.claude/setup.mjs" | cut -d' ' -f1)" >> "$T/ioc.tsv"
    echo 'other()' > "$T/src/site/.vscode/setup.mjs"
    echo '{"tasks":[{"command":"node .vscode/setup.mjs","runOptions":{"runOn":"folderOpen"}}]}' > "$T/src/site/.vscode/tasks.json"
    echo 'mine()' > "$T/src/ok/.vscode/setup.mjs"          # nothing starts it
    echo 'evil()' > "$T/src/app/node_modules/.vscode/setup.mjs"   # pruned
    # shellcheck disable=SC2329
    ss() { printf '0 0 192.0.2.10:44321 203.0.113.66:8080\n0 0 [::ffff:192.0.2.10]:5000 [::ffff:198.51.100.3]:443\n'; }
    ANZEN_IOC_FILE="$T/ioc.tsv" IOC_SCAN_DIRS="$T/src" _compromise_ioc_check
    grep -q $'^FAIL\t.*Connection to a known malware server: 203.0.113.66 (test-2026, exfiltration server)' "$FINDINGS_FILE"
    grep -q $'^FAIL\t.*Known malware file: .*/src/app/.claude/setup.mjs (test-2026, setup.mjs (loader))' "$FINDINGS_FILE"
    grep -q $'^WARN\t.*Editor settings start a setup.mjs loader.*/src/site/.vscode/tasks.json' "$FINDINGS_FILE"
    [ "$(grep -c 'setup.mjs' "$FINDINGS_FILE")" -eq 2 ]
}

@test "compromise: clean host has no supply-chain indicators; shipped ioc.tsv is well-formed" {
    mkdir -p "$T/clean"
    # shellcheck disable=SC2329
    ss() { echo "0 0 192.0.2.10:44321 198.51.100.3:443"; }
    IOC_SCAN_DIRS="$T/clean" _compromise_ioc_check
    grep -q $'^OK\t.*No known malware servers or loader files' "$FINDINGS_FILE"
    ! grep -vE '^(#|$)' "$ANZEN_DIR/lib/data/ioc.tsv" \
        | grep -vE $'^(ip\t[0-9a-f.:]+|sha256\t[0-9a-f]{64})\t[a-z0-9-]+\t[^\t]+\thttps://[^\t]+$'
}

@test "compromise: a client with a mining-pool port as its source port is not a pool" {
    [ "$EUID" -eq 0 ] || skip "needs root"
    ss() { case "$*" in
        *established*) printf '0 0 192.0.2.10:443 198.51.100.7:45700 users:(("nginx",pid=1,fd=1))\n0 0 192.0.2.10:50111 198.51.100.8:45700 users:(("x",pid=2,fd=1))\n' ;;
        *) echo 'LISTEN 0 511 0.0.0.0:443 0.0.0.0:*' ;; esac; }
    ANZEN_LD_SO_PRELOAD="$T/none" run_compromise_check || true
    grep -q 'mining-pool port: 198.51.100.8:45700' "$FINDINGS_FILE"
    ! grep -q '198.51.100.7:45700' "$FINDINGS_FILE" || false
}
