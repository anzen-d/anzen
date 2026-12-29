#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_map.bats — lib/data/checks.tsv covers every check message

setup_file() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    MAP="$ANZEN_DIR/lib/data/checks.tsv"
    MSGS="$BATS_FILE_TMPDIR/messages.tsv"
    export ANZEN_DIR MAP MSGS
    _messages > "$MSGS"
}

# _messages — every message of the check sources as findings lines
# (LEVEL SECTION MESSAGE). Each $value in a message or section becomes "1".
_messages() {
    local f
    for f in "$ANZEN_DIR"/lib/checks/*.sh "$ANZEN_DIR"/lib/checks/runtimes/*.sh "$ANZEN_DIR"/lib/checks/runtimes/k8s/*.sh "$ANZEN_DIR"/plugins/*.sh; do
        case "$f" in */runtimes/*) printf '@section\tContainer Security\n' ;; *) echo @file ;; esac
        cat "$f"
    done | awk '
        BEGIN {
            # Messages of the helpers below, written out there with real values
            split("1: 1|1: 1 (expected 1)|1 — 1|1 — 1 (expected 1 or stricter)|1 present|Missing 1|1 on 1:1 1|1 on 1:1 1 (local only)|[k8s] Could not check 1: kubectl get 1 failed|[k8s] Could not evaluate 1: awk failed|[k8s] 1|[k8s] 1: 1|[k8s] 1 does not have the expected setting: 1", t, "|")
            for (i in t) template[t[i]] = 1
        }
        # The text of a double-quoted string that starts at the front of s
        function text(s,   out, i, c, depth) {
            out = ""; i = 2
            while (i <= length(s)) {
                c = substr(s, i, 1)
                if (c == "\\") { out = out substr(s, i + 1, 1); i += 2; continue }
                if (c == "\"") return out
                if (c != "$") { out = out c; i++; continue }
                out = out "1"; i++; c = substr(s, i, 1)
                if (c != "{" && c != "(") {
                    while (substr(s, i, 1) ~ /[A-Za-z0-9_]/) i++
                    continue
                }
                depth = 0
                do {
                    c = substr(s, i++, 1)
                    if (c ~ /[{(]/) depth++; else if (c ~ /[})]/) depth--
                } while (depth > 0 && i <= length(s))
            }
            return out
        }
        # Helpers above the first section line belong to that first section
        function emit(level, msg) {
            if (section == "") { early[++n] = msg; lvl[n] = level; return }
            # cve.sh reports what its awk program built: written out at the end
            if (msg == "1" && section ~ /^Exploited CVEs/) return
            print level "\t" section "\t" msg
            # ssh.sh runs this check for the containers too
            if (msg ~ /SSHole/) print level "\tContainer Security\t" msg
        }
        function start(name,   i) {
            section = name
            for (i = 1; i <= n; i++) emit(lvl[i], early[i])
            n = 0
        }
        /^@file/ { section = ""; n = 0; next }
        /^@section\t/ { sub(/^@section\t/, ""); start($0); next }
        /^[[:space:]]*#/ { next }
        # Helpers that build the message from their arguments
        /^ *_sysctl_check [a-z]/ { split($0, q, "\""); emit("OK", q[2] ": 1"); emit("WARN", q[2] ": 0 (expected 1)"); next }
        /^ *_check_perm \//      { split($0, q, " "); emit("OK", q[2] " — 600 root:root"); emit("FAIL", q[2] " — 666 root:root (expected 600 or stricter)"); next }
        /^ *_chk "/              { split($0, q, "\""); emit("OK", q[2] " present"); emit("WARN", "Missing " q[2]); next }
        /_k8s_get "/             { q[1] = $0; sub(/.*_k8s_get /, "", q[1]); emit("WARN", "[k8s] Could not check " text(q[1]) ": kubectl get x failed") }
        /_k8s_scanned [a-z]/     { split($0, q, "\""); emit("WARN", "[k8s] Could not evaluate " (q[2] ? q[2] : "pods") ": awk failed") }
        /_k8s_(pass|none) [a-z]/ { q[1] = $0; sub(/^[^"]*/, "", q[1]); emit("OK", "[k8s] " text(q[1])) }
        # The flag table of the control plane
        /^(kube-[a-z-]+|etcd)\|/ { split($0, q, "|"); emit("OK", "[k8s] " q[1] ": " q[6]); emit("WARN", "[k8s] " q[1] " does not have the expected setting: " q[6]); next }
        # INFO lines with a check: they are in the report with f_status
        /^ *info "\[k8s\] [^$]/  { q[1] = $0; sub(/^ *info /, "", q[1]); emit("INFO", text(q[1])) }
        /="answers without auth/ { emit("FAIL", "etcd on 1:2379 answers without authentication"); emit("WARN", "etcd on 1:2379 answers without authentication (local only)") }
        /="accepts the default/  { emit("FAIL", "RabbitMQ on 1:15672 accepts the default guest login"); emit("WARN", "RabbitMQ on 1:15672 accepts the default guest login (local only)") }
        {
            line = $0
            while (match(line, /(^|[^A-Za-z0-9_$-])(ok|warn|fail|section) +"/)) {
                word = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH - 1)
                gsub(/[^a-z]/, "", word); msg = text(line)
                if (word == "section") { start(msg); continue }
                if (!(msg in template)) emit(toupper(word), msg)
            }
        }'
    # cve.sh builds these messages in awk
    local where
    for where in host containers; do
        printf 'FAIL\tVulnerabilities (%s)\topenssl 3.0.1 in host: ACTIVELY EXPLOITED CVE-2026-0001 (CISA KEV, due 2026-01-01) — 1 CRITICAL\n' "$where"
        printf 'FAIL\tVulnerabilities (%s)\topenssl 3.0.1 in host: 1 CRITICAL, 2 HIGH — CVE-2026-0002\n' "$where"
        printf 'WARN\tVulnerabilities (%s)\topenssl 3.0.1 in host: 2 HIGH — CVE-2026-0002\n' "$where"
    done
}

@test "checks map: the messages are found in the sources" {
    # Guards the extraction: without messages every other test would pass
    [ "$(wc -l < "$MSGS")" -gt 400 ]
    [ "$(cut -f2 "$MSGS" | sort -u | wc -l)" -gt 40 ]
    grep -qF $'FAIL\tSSH Configuration\tPermitRootLogin: yes — direct root SSH login allowed' "$MSGS"
    grep -qF $'WARN\tKernel Hardening (sysctl)\tASLR: 0 (expected 1)' "$MSGS"
    grep -qF $'WARN\tContainer Security\t[k8s] Could not check privileged pods' "$MSGS"
    # No line may come out broken
    run awk -F'\t' 'NF != 3 || $2 == "" || $3 == ""' "$MSGS"
    [ -z "$output" ]
}

@test "checks map: every message has a line" {
    source "$ANZEN_DIR/lib/controls.sh"
    local missing
    missing=$(FINDINGS_FILE=$MSGS _findings_map "$MAP" 6 | paste - "$MSGS" | awk -F'\t' '$1 == ""')
    echo "messages without a line in checks.tsv:$missing"
    [ -z "$missing" ]
}

@test "checks map: every line is the first match of a message" {
    source "$ANZEN_DIR/lib/controls.sh"
    # Field 3 becomes the line number, so the shared matcher says which line won
    awk -F'\t' -v OFS='\t' '!/^[[:space:]]*(#|$)/ { $3 = NR; print }' "$MAP" > "$BATS_TEST_TMPDIR/numbered"
    local dead
    dead=$(FINDINGS_FILE=$MSGS _findings_map "$BATS_TEST_TMPDIR/numbered" 6 | awk -F'\t' '
        NR == FNR { hit[$1] = 1; next }
        # The other editions have their own messages and tests
        /^# ── / { other = /(Windows|macOS) edition/ }
        other { next }
        !/^[[:space:]]*(#|$)/ && !(FNR in hit) { print "line " FNR ": " $1 " / " $2 }' - "$MAP")
    echo "lines that match no message, or only after an earlier line: $dead"
    [ -z "$dead" ]
}

@test "checks map: fields are well formed and lines of one check agree" {
    run awk -F'\t' '
        /^[[:space:]]*(#|$)/ { next }
        { bad = "" }
        NF != 6 { bad = NF " fields" }
        $3 !~ /^[a-z0-9_]+\.[a-z0-9_]+\.[a-z0-9_]+$/ { bad = "CHECK_ID " $3 }
        $4 !~ /^(critical|high|medium|low)$/ { bad = "severity " $4 }
        $5 !~ /[^ ]/ { bad = "empty title" }
        $6 != "-" && $6 !~ /^CIS [^|]+\|[0-9]+(\.[0-9]+)*\|[0-9]+(\.[0-9]+)*$/ { bad = "CIS_BENCHMARK " $6 }
        ($3 in seen) && seen[$3] != $4 FS $5 FS $6 { bad = $3 " differs from an earlier line" }
        { seen[$3] = $4 FS $5 FS $6 }
        bad { print "line " NR ": " bad; n++ }
        END { exit n > 0 }' "$MAP"
    echo "$output"
    [ "$status" -eq 0 ]
}

@test "checks map: every f_check name in the sources has a line" {
    local id unknown=""
    for id in $(grep -rhoE '(^|[[:space:];&{])f_check +"?[a-z0-9_.]+' "$ANZEN_DIR"/lib/checks "$ANZEN_DIR"/plugins | sed 's/.*[ "]//' | sort -u); do
        cut -f3 "$MAP" | grep -qxF "$id" || unknown="$unknown $id"
    done
    echo "f_check names without a line in checks.tsv:$unknown"
    [ -z "$unknown" ]
}
