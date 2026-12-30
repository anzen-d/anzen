#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_finding_v2.bats — lib/finding.sh, lib/report_json_v2.sh, --json-v2

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    WORK="$(mktemp -d)"
    FINDINGS_FILE="$WORK/findings"
    : > "$FINDINGS_FILE"
    NO_COLOR=true QUIET=false ANZEN_VERSION=9.9.9 OS_PRETTY='Test "OS"'
    ANZEN_CHECKS_FILE="$WORK/checks.tsv"
    ANZEN_CONTROLS_FILE="$WORK/controls.tsv"
    printf '%s\n' '# SECTION MESSAGE CHECK_ID SEVERITY TITLE CIS' \
        $'SSH Configuration\troot login\tssh.root_login\thigh\tRoot can log in over SSH\tCIS Test Benchmark|1.0.0|5.1.20' \
        $'SSH Configuration\t.\tssh.general\tlow\tSSH setting\t-' \
        $'Container.*\tnever matches this\tk8s.binding\tcritical\tcluster-admin binding\t-' > "$ANZEN_CHECKS_FILE"
    printf '%s\n' $'SSH Configuration\t.\tNIST AC-17\tA.8.5, A.5.15,A.8.5,B.1\tArt. 21(2)(i),Art. 21(2)(j)' \
        $'Container.*\t.\tNIST AC-6\t-\t-' $'Old Section\t.\tNIST CM-6' > "$ANZEN_CONTROLS_FILE"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    source "$ANZEN_DIR/lib/finding.sh"
    source "$ANZEN_DIR/lib/remediate.sh"
    source "$ANZEN_DIR/lib/report_json_v2.sh"
}

teardown() { rm -rf "$WORK"; }

command -v python3 >/dev/null || PY_MISSING=1
need_python() { [ -z "${PY_MISSING:-}" ] || skip "python3 not installed"; }

# report — write the v2 report and check it against the schemas (JSON syntax
# only where python3-jsonschema is missing)
report() { generate_json_v2_report "$WORK/r.json" && valid "$WORK/r.json"; }
valid() {
    python3 - "$ANZEN_DIR/schema" "$1" <<'PY'
import json, sys
load = lambda p: json.loads(open(p, "rb").read().decode("utf-8"))
doc = load(sys.argv[2])
try:
    import jsonschema
except ImportError:
    sys.exit(0)
env, finding = (load(f"{sys.argv[1]}/{n}-v2.schema.json") for n in ("report", "finding"))
env["properties"]["findings"]["items"] = finding   # the $ref, without a resolver
jsonschema.Draft202012Validator(env).validate(doc)
PY
}
# q EXPR — evaluate a python expression with d = report, f = its findings
q() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); f=d["findings"]; print(eval(sys.argv[2]))' "$WORK/r.json" "$1"; }

@test "details of a finding reach the report, from f_check and remedy" {
    need_python
    _f_module docker_security
    section "Container Security"
    f_check k8s.binding
    f_resource k8s.clusterrolebinding ci-deployer
    f_asset cluster/prod
    f_evidence api "kubectl get clusterrolebindings" "ServiceAccount/ci"
    f_evidence_redacted file /etc/token
    f_cvss 3.1 9.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    fail "cluster-admin binding: ci-deployer"
    remedy "kubectl delete clusterrolebinding ci-deployer  # review first"
    report
    [ "$(q 'len(f), f[0]["check_id"], f[0]["severity"], f[0]["status"], f[0]["title"], f[0]["module"]')" = \
        "(1, 'k8s.binding', 'critical', 'fail', 'cluster-admin binding', 'docker_security')" ]
    [ "$(q 'f[0]["resource"]')" = "{'asset_id': 'cluster/prod', 'type': 'k8s.clusterrolebinding', 'name': 'ci-deployer'}" ]
    [ "$(q '[(e["type"], e["value"], e["redacted"]) for e in f[0]["evidence"]]')" = \
        "[('api', 'ServiceAccount/ci', False), ('file', '[redacted]', True)]" ]
    [ "$(q 'f[0]["cvss"]["score"], f[0]["remediation_steps"]')" = \
        "(9.8, [{'order': 1, 'type': 'bash', 'text': 'review first (changes the cluster, which can stop pods or take access away)', 'command': 'kubectl delete clusterrolebinding ci-deployer', 'requires_review': True}])" ]
    [ "$(q 'f[0]["id"]')" = "$(cut -f4 "$FINDINGS_FILE")" ]
}

@test "details are used once: the next finding starts empty" {
    f_check a.b; f_resource x y; f_asset cluster/z; f_status error; f_evidence api s v; f_cvss 3.1 5 v
    warn "first"
    warn "second"
    f_check left.over
    _f_module next
    ok "third"
    [ "$(sed -n 2p "$FINDINGS_FILE.meta")" = $'\t\tfail\t\t\t\t\t' ]
    [ "$(sed -n 3p "$FINDINGS_FILE.meta")" = $'next\t\tpass\t\t\t\t\t' ]
}

@test "section and message choose check, severity, CIS, ISO and NIS2" {
    need_python
    section "SSH Configuration"
    fail "Root login is on"
    ok "Protocol 2"
    section "Old Section"
    warn "something"
    section "Not Mapped & new"
    fail "x"
    info "plain info is left out"
    report
    [ "$(q '[(x["check_id"], x["severity"], x["status"]) for x in f]')" = \
        "[('ssh.root_login', 'high', 'fail'), ('ssh.general', 'low', 'pass'), ('old_section.other', 'medium', 'fail'), ('not_mapped_new.other', 'high', 'fail')]" ]
    [ "$(q 'f[0]["cis_benchmark"], f[1]["cis_benchmark"]')" = \
        "([{'name': 'CIS Test Benchmark', 'version': '1.0.0', 'section': '5.1.20'}], [])" ]
    [ "$(q 'f[0]["iso_27001_control"], f[0]["nis2_ref"], f[2]["iso_27001_control"]')" = \
        "(['A.8.5', 'A.5.15'], ['Art. 21(2)(i)', 'Art. 21(2)(j)'], [])" ]
    # Without f_evidence the v1 message says what was seen
    [ "$(q 'f[0]["evidence"][0]["value"], f[3]["title"]')" = "('Root login is on', 'x')" ]
}

@test "Ubuntu 24.04 benchmark sections only on that system, Docker and Kubernetes ones on all" {
    need_python
    printf '%s\n' $'S\tubuntu\ta.u\tlow\tT\tCIS Ubuntu Linux 24.04 LTS Benchmark|1.0.0|5.1.20' \
        $'S\tdocker\ta.d\tlow\tT\tCIS Docker Benchmark|1.6.0|2.1' \
        $'S\tkube\ta.k\tlow\tT\tCIS Kubernetes Benchmark|2.0|5.1.1' > "$ANZEN_CHECKS_FILE"
    section S; warn ubuntu; warn docker; warn kube
    local os
    for os in "ubuntu 24.04" "ubuntu 22.04" "debian 13" "linuxmint 24.04"; do
        OS_ID=${os% *} OS_VERSION=${os#* }
        report
        local want="['5.1.20', '2.1', '5.1.1']"
        [ "$os" = "ubuntu 24.04" ] || want="['2.1', '5.1.1']"
        [ "$(q '[c["section"] for x in f for c in x["cis_benchmark"]]')" = "$want" ]
    done
}

@test "the shipped checks.tsv and controls.tsv give a valid report" {
    need_python
    unset ANZEN_CHECKS_FILE ANZEN_CONTROLS_FILE
    OS_ID=ubuntu OS_VERSION=24.04
    section "SSH Configuration"
    fail "PermitRootLogin is yes"
    # Every shipped check ID by name: severity, title and benchmark of each line
    local id
    while IFS= read -r id; do f_check "$id"; warn "by name"; done \
        < <(grep -v '^#' "$ANZEN_DIR/lib/data/checks.tsv" | cut -f3 | sort -u)
    report
    [ "$(q 'f[0]["check_id"], f[0]["severity"], f[0]["cis_benchmark"][0]["section"]')" = "('ssh.daemon.root_login', 'high', '5.1.20')" ]
    [ "$(q 'f[0]["iso_27001_control"], f[0]["nis2_ref"]')" = "(['A.8.2', 'A.8.5'], ['Art. 21(2)(i)'])" ]
    # A title that is still the message means the line was not found
    [ "$(q 'len(f) > 100, [x["check_id"] for x in f if x["title"] == "by name"]')" = "(True, [])" ]
}

@test "works without checks.tsv and controls.tsv, and with no findings" {
    need_python
    ANZEN_CHECKS_FILE="$WORK/none" ANZEN_CONTROLS_FILE="$WORK/none"
    report
    [ "$(q 'len(f), d["asset"]["os"], d["tool"]["version"]')" = "(0, 'Test \"OS\"', '9.9.9')" ]
    ok "fine"
    report
    [ "$(q 'f[0]["check_id"], f[0]["severity"], f[0]["title"]')" = "('general.other', 'info', 'fine')" ]
}

@test "f_status: error is never a pass, INFO with a status is written" {
    need_python
    f_status error; warn "kubectl could not list pods"
    f_status error; ok "wrong level"
    f_status not_applicable; info "no cluster"
    f_status eror 2>/dev/null; ok "typo"
    report
    [ "$(q '[x["status"] for x in f]')" = "['error', 'error', 'not_applicable', 'error']" ]
}

@test "accepted findings and FAIL_AS_WARN: one meta line each, same ID" {
    need_python
    ACCEPTED_UNTIL[$(_finding_id General "known risk")]=2999-01-01
    ACCEPTED_REASON[$(_finding_id General "known risk")]="ticket 1"
    f_check a.b; fail "known risk"
    FAIL_AS_WARN="noisy"
    f_check c.d; fail "noisy thing"
    report
    [ "$(wc -l < "$FINDINGS_FILE.meta")" -eq 2 ]
    [ "$(q '[(x["check_id"], x["status"], x["severity"]) for x in f]')" = \
        "[('a.b', 'accepted', 'medium'), ('c.d', 'fail', 'medium')]" ]
    [ "$(q 'f[0]["id"]')" = "$(_finding_id General "known risk")" ]
}

@test "accepted finding: the reason and date reach v2, with and without own evidence" {
    need_python
    ACCEPTED_UNTIL[$(_finding_id General "known risk")]=2999-01-01
    ACCEPTED_REASON[$(_finding_id General "known risk")]="ticket 1"
    f_evidence file /etc/x "a=b"; fail "known risk"
    fail "known risk"
    report
    [ "$(q '[[e["value"] for e in x["evidence"]] for x in f]')" = \
        "[['a=b', '[accepted until 2999-01-01: ticket 1]'], ['known risk [accepted until 2999-01-01: ticket 1]']]" ]
}

@test "two findings with one ID keep their own details" {
    need_python
    f_resource file /a; warn "Disk at 81%"
    f_resource file /b; warn "Disk at 86%"
    report
    [ "$(q 'f[0]["id"] == f[1]["id"], [x["resource"]["name"] for x in f]')" = "(True, ['/a', '/b'])" ]
}

@test "line count mismatch: metadata ignored, said on stderr" {
    need_python
    f_check a.b; f_status error; warn "one"
    ACCEPTED_UNTIL[$(_finding_id General two)]=2999-01-01 ACCEPTED_REASON[$(_finding_id General two)]=why
    warn "two"
    echo stray >> "$FINDINGS_FILE.meta"
    run generate_json_v2_report "$WORK/r.json"
    [ "$status" -eq 0 ]
    [[ "$output" == *"2 findings but 3 metadata lines, metadata ignored"* ]]
    valid "$WORK/r.json"
    [ "$(q '[(x["check_id"], x["status"]) for x in f]')" = "[('general.other', 'fail'), ('general.other', 'accepted')]" ]
}

@test "hostile values stay one meta line and give valid JSON" {
    need_python
    local bad=$'a\tb\nc\r"\\ \x1e\x1f\x01\x1b[31m\x7f \xff\xc0\xaf\xed\xa0\x80\xf5 \xc8\x99 \xf0\x9f\x90\x9d \xe2\x82'
    f_check "$bad"; f_resource "$bad" "$bad"; f_asset "$bad"; f_evidence "$bad" "$bad" "$bad"; f_cvss "$bad" "$bad" "$bad"
    fail "$bad"
    remedy "rm -- $bad  # $bad"
    f_check $'a.b\nc.d'; f_asset $'cluster/\xff'; f_evidence command id "$(printf 'x%.0s' {1..5000})"
    f_cvss 3.1 11 v
    fail "long"
    remedy "$(printf '#\n')"
    [ "$(wc -l < "$FINDINGS_FILE.meta")" -eq 2 ]
    [ "$(awk -F'\t' 'NF != 8' "$FINDINGS_FILE.meta" | wc -l)" -eq 0 ]
    report
    [ "$(q 'f[0]["evidence"][0]["type"], f[0]["cvss"], f[1]["cvss"], f[1]["remediation_steps"]')" = "('command', None, None, [])" ]
    [ "$(q '"\u0219 \U0001f41d" in f[0]["evidence"][0]["value"], "\ufffd" in f[0]["resource"]["name"]')" = "(True, True)" ]
    [ "$(q 'f[0]["remediation_steps"][0]["requires_review"], f[1]["resource"]["asset_id"]')" = "(True, 'cluster/�')" ]
    [ "$(q 'len(f[1]["evidence"][0]["value"])')" -lt 1100 ]
}

@test "remediation: advice is manual, risky commands and notes need a review" {
    need_python
    warn a1; remedy "# Move the key to a vault"
    warn a2; remedy "chmod 600 /etc/x"
    warn a3; remedy "ufw enable"
    warn a4; remedy "rm /etc/y  # remove it unless you created it"
    warn a5; remedy "usermod -L <username>"
    warn a6
    report
    [ "$(q '[[(s["type"], s["text"], s.get("requires_review")) for s in x["remediation_steps"]] for x in f]')" = \
        "[[('manual', 'Move the key to a vault', None)], [('bash', 'Run this command', False)], [('bash', 'Run this command (turns on a firewall, which can cut your remote session)', True)], [('bash', 'remove it unless you created it', True)], [('bash', 'Run this command', True)], []]" ]
}

@test "output.sh alone: f_* do nothing, no meta file" {
    run bash -c 'set -u; source "$1/lib/output.sh"; FINDINGS_FILE=$2; f_check a.b; f_status error; f_resource a b
        f_asset a/b; f_cvss 1 2 3; f_evidence a b c; f_evidence_redacted a b; f_cut a.b; warn "x"' _ "$ANZEN_DIR" "$WORK/alone"
    [ "$status" -eq 0 ]
    [ "$output" = "[WARN] x" ]
    [ -s "$WORK/alone" ]
    [ ! -e "$WORK/alone.meta" ] && [ ! -e "$WORK/alone.run" ]
}

# ── anzen.sh ──────────────────────────────────────────────────────────────────

# Two custom modules; the first one is slower, so --parallel must sort them
custom_conf() {
    mkdir -p "$WORK/cc"
    printf 'run_site_a_check() { section "Site A"; sleep 1; f_check site.a; fail "a broken"; }\n' > "$WORK/cc/site_a.sh"
    printf 'run_site_b_check() { section "Site B"; f_check site.b; f_status error; warn "b unknown"; f_check stale.one; }\n' > "$WORK/cc/site_b.sh"
    printf 'CUSTOM_CHECKS_DIR=%s\n' "$WORK/cc" > "$WORK/c.conf"
    chmod 600 "$WORK/c.conf"
}

@test "--json-v2 --parallel: metadata follows its finding" {
    need_python
    custom_conf
    run "$ANZEN_DIR/anzen.sh" --config="$WORK/c.conf" --check=site_a --check=site_b --parallel --json-v2 --output="$WORK/r.json"
    [ "$status" -eq 1 ]
    [[ "$output" != *"metadata ignored"* ]]
    valid "$WORK/r.json"
    [ "$(q '[(x["module"], x["check_id"], x["status"]) for x in f]')" = "[('site_a', 'site.a', 'fail'), ('site_b', 'site.b', 'error')]" ]
}

@test "coverage: modules that ran, were not selected or failed, and cut lists" {
    need_python
    # Without any module nobody knows what ran
    f_cut a.b
    report
    [ "$(q '"coverage" in d')" = False ]

    custom_conf
    echo 'run_site_c_check() { section "Site C"; : | { f_cut site.c site.d; f_cut site.c; }; ok "c"; }' > "$WORK/cc/site_c.sh"
    echo 'run_site_d_check() { section "Site D"; exit 3; }' > "$WORK/cc/site_d.sh"
    echo 'run_site_e_check() { (' > "$WORK/cc/site_e.sh"
    echo 'EXCLUDE_CHECKS="site_b"' >> "$WORK/c.conf"
    local all=(--check=site_a --check=site_b --check=site_c)
    run "$ANZEN_DIR/anzen.sh" --config="$WORK/c.conf" "${all[@]}" --json-v2 --output="$WORK/r.json"
    valid "$WORK/r.json"
    [ "$(q 'd["coverage"]["modules_run"], d["coverage"]["modules_failed"], d["coverage"]["checks_cut"]')" = \
        "(['site_a', 'site_c'], ['site_e'], ['site.c', 'site.d'])" ]
    [ "$(q '"site_b" in d["coverage"]["modules_not_selected"], "ssh" in d["coverage"]["modules_not_selected"], d["coverage"]["privileged"]')" = \
        "(True, True, $([ "$(id -u)" -eq 0 ] && echo True || echo False))" ]
    # A module that ends the whole process: seen only when it runs in its own
    run "$ANZEN_DIR/anzen.sh" --config="$WORK/c.conf" "${all[@]}" --check=site_d --parallel --json-v2 --output="$WORK/r.json"
    valid "$WORK/r.json"
    [ "$(q 'd["coverage"]["modules_run"], d["coverage"]["modules_failed"], d["coverage"]["checks_cut"]')" = \
        "(['site_a', 'site_c'], ['site_d', 'site_e'], ['site.c', 'site.d'])" ]
}

@test "every f_cut names a check in checks.tsv, also in plugins" {
    local id n=0
    for id in $(grep -rhoE 'f_cut [a-z0-9_. ]+' "$ANZEN_DIR/lib/checks" "$ANZEN_DIR/plugins" | sed 's/^f_cut//'); do
        n=$((n + 1))
        awk -F'\t' -v id="$id" '$3 == id { f = 1 } END { exit !f }' "$ANZEN_DIR/lib/data/checks.tsv" || { echo "unknown: $id"; return 1; }
    done
    [ "$n" -eq 13 ]
}

@test "a list that reaches its limit is marked, a shorter one is not" {
    source "$ANZEN_DIR/lib/checks/compiler.sh"
    source "$ANZEN_DIR/lib/checks/secrets.sh"
    source "$ANZEN_DIR/lib/checks/systemd_hardening.sh"
    source "$ANZEN_DIR/lib/checks/files.sh"
    source "$ANZEN_DIR/lib/checks/tls.sh"
    source "$ANZEN_DIR/lib/checks/path_check.sh"
    local n i dir="$WORK/bin2"; mkdir "$dir"
    # find gives $n files that exist, systemctl gives $n services
    find() {
        local nul=false; [[ " $* " != *" -print0 "* ]] || nul=true
        for ((i = 1; i <= n; i++)); do if ! $nul; then echo "$dir/f$i"; else printf '%s\0' "$dir/f$i"; fi; done
    }
    systemctl() { case "$1 $2" in "list-units "*) for ((i = 1; i <= n; i++)); do echo "app$i.service loaded"; done ;; esac; }
    stat() { case "$2" in %U) echo nobody ;; *) echo 666 ;; esac; }
    openssl() { return 1; }; ss() { :; }
    for ((i = 1; i <= 50; i++)); do echo "password = abcdef" > "$dir/f$i"; done
    cuts() { rm -f "$FINDINGS_FILE.run"; "run_$1_check" > /dev/null 2>&1; [ ! -f "$FINDINGS_FILE.run" ] || cut -f2 "$FINDINGS_FILE.run" | sort -u | tr '\n' ' '; }
    n=4;  [ -z "$(cuts compiler)" ]
    n=5;  [ "$(cuts compiler)" = "compiler.tools.temp_interpreter " ]
    n=4;  [ -z "$(cuts secrets)" ]
    n=10; [ "$(cuts secrets)" = "secrets.files.env secrets.files.hardcoded secrets.keys.permissions " ]
    for ((i = 1; i <= 50; i++)); do echo "nothing" > "$dir/f$i"; done
    n=9;  [[ "$(cuts secrets)" != *hardcoded* ]]
    n=50; [[ "$(cuts secrets)" != *hardcoded* ]]
    n=50; [[ "$(ANZEN_CONF_CAP=50 cuts secrets)" == *hardcoded* ]]   # nothing found among the first 50
    n=9;  [ -z "$(cuts systemd_hardening)" ]
    n=10; [ "$(cuts systemd_hardening)" = "systemd.service.root_user " ]
    n=20; [ "$(cuts systemd_hardening)" = "systemd.service.root_user systemd.service.sandbox " ]
    n=19; [ -z "$(cuts tls)" ]
    n=20; [ "$(cuts tls)" = "tls.certificate.expiry tls.certificate.missing_san tls.certificate.weak_key tls.certificate.weak_signature " ]
    n=4 WW_FILE_CAP=4; [ -z "$(cuts files)" ]
    n=5 WW_FILE_CAP=4; [ "$(cuts files)" = "files.world_writable.file " ]
    n=1;  [ -z "$(PATH="$dir:/usr/bin:/bin" cuts path_check)" ]
    n=5;  [ "$(PATH="$dir:/usr/bin:/bin" cuts path_check)" = "path.binaries.owner " ]
}

@test "--json --json-v2: v1 report unaffected, two files, temp files gone" {
    need_python
    custom_conf
    local common=(--config="$WORK/c.conf" --check=site_a --check=site_b --check=path_check --no-color)
    run "$ANZEN_DIR/anzen.sh" "${common[@]}" --json --output="$WORK/v1.json"
    local out1; out1=$(grep -E '^\[' <<< "$output")
    # Log the temp files of this run only: other tests share /tmp
    local real; real=$(command -v mktemp); mkdir -p "$WORK/bin"
    printf '#!/bin/sh\nf=$("%s" "$@") || exit 1\necho "$f" >> "%s"\necho "$f"\n' "$real" "$WORK/made" > "$WORK/bin/mktemp"
    chmod +x "$WORK/bin/mktemp"
    PATH="$WORK/bin:$PATH" run "$ANZEN_DIR/anzen.sh" "${common[@]}" --json --json-v2 --output="$WORK/both.json"
    [ "$status" -eq 1 ]
    [ "$(grep -E '^\[' <<< "$output")" = "$out1" ]
    diff <(grep -vE '"(date|durations)"' "$WORK/v1.json") <(grep -vE '"(date|durations)"' "$WORK/both.json")
    valid "$WORK/both.v2.json"
    grep -q '/anzen_findings\.' "$WORK/made"
    local made
    while IFS= read -r made; do
        [ ! -e "$made" ] && [ ! -e "$made.meta" ] && [ ! -e "$made.tmp" ] && [ ! -e "$made.run" ] || { echo "left behind: $made"; false; }
    done < "$WORK/made"
}

@test "default v2 file name is not read as a v1 report" {
    custom_conf
    cp -r "$ANZEN_DIR" "$WORK/anzen"; rm -rf "$WORK/anzen/reports"
    run "$WORK/anzen/anzen.sh" --config="$WORK/c.conf" --check=site_a --json-v2
    ls "$WORK"/anzen/reports/anzen-v2_*.json
    run "$WORK/anzen/anzen.sh" --config="$WORK/c.conf" --explain=site-a-00000000
    [ "$status" -eq 1 ]
    [[ "$output" == *"run 'anzen --json' first"* ]]
}
