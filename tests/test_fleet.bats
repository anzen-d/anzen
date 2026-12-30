#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_fleet.bats — --remote fleet mode with a local stand-in for ssh

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    T="$(mktemp -d)"
    # Fake ssh: skip "-o X" options and the host, run the command locally
    cat > "$T/ssh" <<'SH'
#!/bin/bash
while [ "$1" = "-o" ]; do shift 2; done
host=$1; shift
echo "$host" >> "${FAKE_SSH_LOG:-/dev/null}"
# Real ssh starts the remote command with a fresh environment
exec env -i PATH="$PATH" HOME="$HOME" bash -c "$*"
SH
    chmod +x "$T/ssh"
    printf 'HISTORY_DIR=%s/hist\nDASHBOARD_FILE=%s/dash.html\nDISK_WARN_PCT=71\n' "$T" "$T" > "$T/c.conf"
    chmod 600 "$T/c.conf"
    export ANZEN_SSH="$T/ssh" FAKE_SSH_LOG="$T/ssh.log"
}

teardown() { rm -rf "$T"; }

@test "fleet: each host's JSON lands in history, dashboard is built" {
    # --check runs are saved only with an explicit --history=
    run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --history="$T/hist" --remote=root@alpha,beta --check=kernel --quiet --no-color
    [ "$status" -ne 255 ]
    # Both runs report the local hostname, so one history dir holds two runs
    [ "$(ls "$T"/hist/*/*.json | wc -l)" -eq 2 ]
    [ -f "$T/dash.html" ]
    grep -qx 'root@alpha' "$T/ssh.log"
    grep -qx 'beta' "$T/ssh.log"
}

@test "fleet: a --check run without --history= stays out of history" {
    run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --remote=h1 --check=kernel --quiet --no-color
    [ "$status" -ne 255 ]
    [ ! -d "$T/hist" ] || [ -z "$(ls -A "$T/hist")" ]
    [ ! -f "$T/dash.html" ]
}

@test "fleet: remote gets scan settings only, and cleans up" {
    printf 'NOTIFY_NTFY_URL=http://secret.invalid/x\n' >> "$T/c.conf"
    # Capture the generated conf by wrapping the fake ssh
    cat > "$T/ssh2" <<SH
#!/bin/bash
args="\$*"
[[ "\$args" == *"cat > "*anzen.conf* ]] && { cat > "$T/shipped.conf"; exit 0; }
exec "$T/ssh" "\$@"
SH
    chmod +x "$T/ssh2"
    ANZEN_SSH="$T/ssh2" run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --remote=h1 --check=kernel --quiet --no-color
    grep -q '^DISK_WARN_PCT=71$' "$T/shipped.conf"
    ! grep -q 'NOTIFY\|HISTORY\|DASHBOARD' "$T/shipped.conf" || false
    [ -z "$(ls -d /tmp/anzen.* 2>/dev/null)" ] || ! ls -d /tmp/anzen.*/anzen.sh 2>/dev/null | grep -q .
}

@test "fleet: invalid host names are rejected before any connection" {
    run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" '--remote=ok,bad;rm -rf /' --check=kernel
    [ "$status" -eq 255 ]
    [ ! -s "$T/ssh.log" ]
}

@test "fleet: --html --output= for one host returns the HTML report" {
    run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --remote=h1 --check=kernel --quiet --no-color \
        --html --output="$T/remote.html"
    grep -qi '<!DOCTYPE html>' "$T/remote.html"
}

@test "fleet: a macOS host runs the macOS edition and lands in history" {
    local stubs="$ANZEN_DIR/tests/macos/stubs"
    # Fake Mac: uname -s says Darwin, macOS commands come from the test stubs
    cat > "$T/sshmac" <<SH
#!/bin/bash
while [ "\$1" = "-o" ]; do shift 2; done
shift
[ "\$*" = "uname -s" ] && { echo Darwin; exit 0; }
exec env -i PATH="$stubs:\$PATH" HOME="$T" NO_COLOR=1 bash -c "\$*"
SH
    chmod +x "$T/sshmac"
    ANZEN_SSH="$T/sshmac" run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --history="$T/hist" --remote=mac1 --html --quiet --no-color
    [ "$status" -ne 255 ]
    local f; f=$(ls "$T"/hist/*/*.json | head -1)
    grep -q '"os": "macOS ' "$f"
    grep -q '"section": "FileVault"' "$f"
    ls "$ANZEN_DIR"/reports/anzen_*.html >/dev/null
    grep -l 'macOS Security Audit' "$ANZEN_DIR"/reports/anzen_*.html | xargs rm -f
}

@test "fleet: a Windows host runs the Windows edition over one PowerShell session" {
    command -v iconv >/dev/null || skip "iconv not installed"
    # Fake Windows OpenSSH: no uname; decodes -EncodedCommand, answers the OS
    # probe, and for the audit checks the files sent on stdin and returns a
    # Windows report as "json<TAB>base64" plus the exit code
    cp "$ANZEN_DIR/docs/demo/history/desktop-win11/20261027T040000Z.json" "$T/win.json"
    sed 's/win1"/desktop-win11"/g' "$ANZEN_DIR/tests/fixtures/windows-v2.json" > "$T/win.v2.json"
    cat > "$T/sshwin" <<SH
#!/bin/bash
while [ "\$1" = "-o" ]; do shift 2; done
shift
case "\$*" in
    "uname -s") echo "'uname' is not recognized" >&2; exit 1 ;;
    "powershell -NoProfile -NonInteractive -EncodedCommand "*) ;;
    *) exit 1 ;;
esac
ps=\$(printf '%s' "\${*##* }" | base64 -d | iconv -f UTF-16LE -t UTF-8)
printf '%s\n' "\$ps" >> "$T/ps.log"
case \$ps in *OSVersion.Platform*) printf 'Win32NT\r\n'; exit 0 ;; esac
cat > "$T/stdin"
printf 'json\t%s\r\n' "\$(base64 < "$T/win.json" | tr -d '\n')"
printf 'v2.json\t%s\r\nrc\t1\r\n' "\$(base64 < "$T/win.v2.json" | tr -d '\n')"
SH
    chmod +x "$T/sshwin"
    printf 'containers-security-0123abcd  2099-01-01  test\n' > "$T/acc"
    printf 'ACCEPT_FILE=%s/acc\n' "$T" >> "$T/c.conf"
    ANZEN_SSH="$T/sshwin" run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --history="$T/hist" \
        --remote=admin@win1 --check=defender --strict --quiet --no-color --json-v2 --output="$T/v2.json"
    [ "$status" -eq 1 ]
    cmp "$T/v2.json" "$T/win.v2.json"
    : > "$T/win.v2.json"
    ANZEN_SSH="$T/sshwin" run "$ANZEN_DIR/anzen.sh" --config="$T/c.conf" --remote=win1 --check=defender --quiet --json-v2 --output="$T/none.json"
    [[ $output == *"[WARN] win1: no v2.json report came back"* ]]
    [ ! -e "$T/none.json" ]
    grep -q '"v2.json" { $a += "-JsonV2" }' "$T/ps.log"
    grep -q '\$f = "json,v2.json" -split' "$T/ps.log"
    ls "$T"/hist/desktop-win11/*.json
    cut -f1 "$T/stdin" | sort | tr '\n' ' ' | grep -qx 'lib/data/checks.tsv lib/data/controls.tsv lib/data/distrusted-certs.tsv lib/data/ioc.tsv windows/anzen.accept windows/anzen.ps1 '
    grep "^windows/anzen.accept	" "$T/stdin" | cut -f2 | base64 -d | grep -q containers-security-0123abcd
    grep -q '"-Check"; $a += "defender"' "$T/ps.log"
    grep -q 'if ("1" -eq "1") { $a += "-Strict" }' "$T/ps.log"
}

# ── --json-v2 ────────────────────────────────────────────────────────────────

# v2_setup — a copy of anzen (reports/ of its own) and a fake ssh where each
# host has its own hostname; $T/<host>.sh, when present, runs after the audit
# with the remote v2 file as $1
v2_setup() {
    cp -r "$ANZEN_DIR" "$T/anzen"; rm -rf "$T/anzen/reports" "$T/anzen/.git"
    cat > "$T/sshv2" <<SH
#!/bin/bash
while [ "\$1" = "-o" ]; do shift 2; done
host=\${1#*@}; shift
[ "\$*" = "uname -s" ] && [ "\$host" = mac1 ] && { echo Darwin; exit 0; }
mkdir -p "$T/bin.\$host"
name=\$host; [ -f "$T/\$host.name" ] && name=\$(cat "$T/\$host.name")
printf '#!/bin/bash\necho "%s"\n' "\$name" > "$T/bin.\$host/hostname"
chmod +x "$T/bin.\$host/hostname"
env -i PATH="$T/bin.\$host:\$PATH" HOME="$T" bash -c "\$*"
rc=\$?
case "\$*" in *"--output="*)
    f=\${*#*--output=}; f=\${f%%/out.json*}/out.v2.json
    [ -f "$T/\$host.sh" ] && bash "$T/\$host.sh" "\$f" ;;
esac
exit \$rc
SH
    chmod +x "$T/sshv2"
    export ANZEN_SSH="$T/sshv2"
}
fleet_v2() { run "$T/anzen/anzen.sh" --config="$T/c.conf" --history="$T/hist" --check=kernel --quiet --no-color --json-v2 "$@"; }
v2_files() { find "$T/anzen/reports" -name 'anzen-v2_*.json' 2>/dev/null | wc -l; }

# valid_v2 FILE... — schema check (JSON syntax only without python3-jsonschema)
valid_v2() {
    command -v python3 >/dev/null || return 0
    python3 - "$ANZEN_DIR/schema" "$@" <<'PY'
import json, sys
load = lambda p: json.loads(open(p, "rb").read().decode("utf-8"))
docs = [load(p) for p in sys.argv[2:]]
try:
    import jsonschema
except ImportError:
    sys.exit(0)
env, finding = (load(f"{sys.argv[1]}/{n}-v2.schema.json") for n in ("report", "finding"))
env["properties"]["findings"]["items"] = finding
for d in docs:
    jsonschema.Draft202012Validator(env).validate(d)
PY
}

@test "fleet --json-v2: one valid report per host, mode 600, own asset ID" {
    v2_setup
    umask 022
    fleet_v2 --remote=root@web1,db1.example.com --json
    [ "$status" -ne 255 ]
    [[ $output != *WARN*"v2 report"* ]]
    local w d; w=$(ls "$T"/anzen/reports/anzen-v2_web1_*.json); d=$(ls "$T"/anzen/reports/anzen-v2_db1.example.com_*.json)
    [ "$(stat -c %a "$w" "$d" | sort -u)" = 600 ]
    grep -q '^  "asset": {"asset_id": "host/web1", "hostname": "web1"' "$w"
    grep -q '"resource": {"asset_id": "host/db1.example.com"' "$d"
    valid_v2 "$w" "$d"
    # v1 results as before, and the v2 files are not among them
    [ "$(ls "$T"/hist/web1/*.json "$T"/hist/db1/*.json | wc -l)" -eq 2 ]
    ! grep -l schema_version "$T"/hist/*/*.json || false
    ls "$T"/anzen/reports/anzen_web1_*.json
}

@test "fleet --json-v2 --output=: one host, one or several formats" {
    v2_setup
    : > "$T/r.json"; chmod 644 "$T/r.json"
    fleet_v2 --remote=web1 --output="$T/r.json"
    grep -q '"schema_version": "2.0"' "$T/r.json"
    [ "$(stat -c %a "$T/r.json")" = 600 ]
    fleet_v2 --remote=web1 --json --output="$T/both.json"
    grep -q '"audited_by"' "$T/both.json"
    grep -q '"schema_version": "2.0"' "$T/both.v2.json"
}

@test "fleet --json-v2: two hosts with one hostname stay two assets and two files" {
    v2_setup
    echo web > "$T/a1.name"; echo web > "$T/b1.name"
    fleet_v2 --remote=a1,b1
    [[ $output == *"[WARN] b1: another host reported the same hostname, its asset ID in the v2 report is host/b1"* ]]
    [ "$(v2_files)" -eq 2 ]
    grep -l '"asset": {"asset_id": "host/web", "hostname": "web"' "$T"/anzen/reports/anzen-v2_web_*.json
    local f; f=$(grep -l '"asset": {"asset_id": "host/b1", "hostname": "web"' "$T"/anzen/reports/anzen-v2_web_*.json)
    ! grep -q '"asset_id": "host/web"' "$f" || false
}

@test "fleet --json-v2: a bad or missing v2 file warns and changes nothing else" {
    v2_setup
    echo 'rm -f "$1"' > "$T/gone.sh"
    echo 'sed -i "s/\"host\/liar\"/\"host\/good\"/" "$1"' > "$T/liar.sh"
    echo 'head -c 700 "$1" > "$1.x"; mv "$1.x" "$1"' > "$T/cut.sh"
    echo 'head -c 21000000 /dev/zero | tr "\0" " " >> "$1"' > "$T/big.sh"
    fleet_v2 --remote=gone,liar,cut,big,good
    [ "$status" -ne 255 ]
    [[ $output == *"[WARN] gone: no v2.json report came back"* ]]
    [[ $output == *"[WARN] liar: v2 report not saved, it is not a valid anzen report of this host"* ]]
    [[ $output == *"[WARN] cut: v2 report not saved"* ]]
    [[ $output == *"[WARN] big: v2.json report not saved, it is larger than 20 MB"* ]]
    [[ $output != *"[WARN] good:"* ]]
    [ "$(v2_files)" -eq 1 ]
    [ "$(ls "$T"/hist/{gone,liar,cut,big,good}/*.json | wc -l)" -eq 5 ]
}

@test "fleet --json-v2: a hostname with a path stays inside the reports and history" {
    v2_setup
    echo '../../../escape' > "$T/evil.name"; echo 'x/y' > "$T/slash.name"
    fleet_v2 --remote=evil,slash
    ls "$T"/hist/evil/*.json "$T"/hist/slash/*.json
    [ "$(v2_files)" -eq 2 ]
    [ -z "$(find "$T" -name '*escape*')" ]
}

@test "fleet --json-v2: a macOS host returns a v2 report too" {
    v2_setup
    sed -i "s|^name=.*|[ \$host = mac1 ] \&\& exec env -i PATH=\"$ANZEN_DIR/tests/macos/stubs:\$PATH\" HOME=\"$T\" bash -c \"\$*\"\n&|" "$T/sshv2"
    run "$T/anzen/anzen.sh" --config="$T/c.conf" --history="$T/hist" --quiet --no-color --json-v2 --remote=mac1 --output="$T/v2.json"
    [ "$status" -ne 255 ]
    [[ $output != *"[WARN] mac1:"* ]]
    grep -q '"os": "macOS ' "$T/v2.json"
    valid_v2 "$T/v2.json"
    [ "$(ls "$T"/hist/*/*.json | wc -l)" -eq 1 ]
}

@test "fleet: two hosts with one short hostname keep both v1 reports" {
    v2_setup
    echo web.example.com > "$T/a1.name"; echo web.example.net > "$T/b1.name"
    run "$T/anzen/anzen.sh" --config="$T/c.conf" --check=kernel --quiet --no-color --json --html --remote=a1,b1
    grep -q '"hostname": "web.example.com"' "$T"/anzen/reports/anzen_web_????????_??????.json
    grep -q '"hostname": "web.example.net"' "$T"/anzen/reports/anzen_web_*-1.json
    ls "$T"/anzen/reports/anzen_web_*-1.html
}

@test "fleet: two hosts with exactly one hostname keep two histories" {
    v2_setup
    echo web > "$T/a1.name"; echo web > "$T/b1.name"
    run "$T/anzen/anzen.sh" --config="$T/c.conf" --history="$T/hist" --check=kernel --quiet --no-color --remote=a1,b1
    [[ $output == *"[WARN] b1: another host reported the same hostname, its name in history and alerts is b1"* ]]
    grep -q '^  "hostname": "web",' "$T"/hist/web/*.json
    grep -q '^  "hostname": "b1",' "$T"/hist/b1/*.json
    [ "$(ls "$T"/hist/*/*.json | wc -l)" -eq 2 ]
}

@test "fleet: a host that hangs is stopped, the next one still runs" {
    v2_setup
    cat > "$T/sshhang" <<SH
#!/bin/bash
[[ "\$*" == *" hang "*"/anzen.sh "* ]] && exec sleep 300
if [[ "\$*" == *" hang mktemp"* ]]; then "$T/sshv2" "\$@" | tee "$T/tmpdir"; exit; fi
exec "$T/sshv2" "\$@"
SH
    chmod +x "$T/sshhang"
    echo FLEET_HOST_TIMEOUT=25 >> "$T/c.conf"
    ANZEN_SSH="$T/sshhang" run "$T/anzen/anzen.sh" --config="$T/c.conf" --history="$T/hist" --check=kernel --quiet --no-color --remote=hang,good
    [ "$status" -eq 255 ]
    [[ $output == *"[WARN] hang: stopped after 25 seconds (FLEET_HOST_TIMEOUT)"* ]]
    [ ! -d "$T/hist/hang" ]
    ls "$T"/hist/good/*.json
    [ -s "$T/tmpdir" ] && [ ! -e "$(cat "$T/tmpdir")" ]
}

@test "fleet: after the timeout the audit also ends on the host" {
    v2_setup
    mkdir "$T/bin.slow"
    printf '#!/bin/bash\necho $$ >> "%s"\nexec sleep 200\n' "$T/slow.pid" > "$T/bin.slow/sysctl"; chmod +x "$T/bin.slow/sysctl"
    echo FLEET_HOST_TIMEOUT=25 >> "$T/c.conf"
    run "$T/anzen/anzen.sh" --config="$T/c.conf" --check=kernel --quiet --no-color --remote=slow
    [ "$status" -eq 255 ]
    [ -s "$T/slow.pid" ]
    local i p; p=$(head -1 "$T/slow.pid")
    for i in $(seq 15); do kill -0 "$p" 2>/dev/null || break; sleep 1; done
    ! kill -0 "$p" 2>/dev/null || { kill "$p"; false; }
}

@test "fleet: --output= in a directory with a dot, a hostname with a backslash, options that do not work" {
    v2_setup
    mkdir "$T/a.d"; echo 'x\\e[2J' > "$T/esc.name"
    run "$T/anzen/anzen.sh" --config="$T/c.conf" --history="$T/hist" --check=kernel --quiet --no-color --remote=esc --json --txt --output="$T/a.d/out" --diff
    [ -s "$T/a.d/out.json" ] && [ -s "$T/a.d/out.txt" ]
    ls "$T"/hist/esc/*.json
    [[ $output == *"[WARN] --diff does not work with --remote"* ]]
    run "$T/anzen/anzen.sh" --config="$T/c.conf" --check=kernel --quiet --no-color --remote=esc --json --output="$T/no/such.json"
    [ "$status" -ge 1 ]
    [[ $output == *"ERROR: esc: could not write the json report to $T/no/such.json"* ]]
}

@test "fleet: a v1 report over the limit or cut short is not saved" {
    v2_setup
    echo 'head -c 21000000 /dev/zero >> "$(dirname "$1")/out.html"' > "$T/bightml.sh"
    echo 'head -c 21000000 /dev/zero >> "$(dirname "$1")/out.json"' > "$T/bigjson.sh"
    cat > "$T/sshcut" <<SH
#!/bin/bash
[[ "\$*" == *" cut cat "*"/out.json" ]] && { "$T/sshv2" "\$@" | head -c 500; exit 255; }
exec "$T/sshv2" "\$@"
SH
    chmod +x "$T/sshcut"
    ANZEN_SSH="$T/sshcut" run "$T/anzen/anzen.sh" --config="$T/c.conf" --history="$T/hist" --check=kernel --quiet --no-color --html --remote=bightml,bigjson,cut,good
    [ "$status" -eq 255 ]
    [[ $output == *"[WARN] bightml: html report not saved, it is larger than 20 MB"* ]]
    [[ $output == *"ERROR: bigjson: no JSON report produced"* ]]
    [[ $output == *"ERROR: cut: no JSON report produced"* ]]
    ls "$T"/hist/bightml/*.json "$T"/hist/good/*.json "$T"/anzen/reports/anzen_good_*.html
    [ ! -d "$T/hist/bigjson" ] && [ ! -d "$T/hist/cut" ]
    [ "$(ls "$T"/anzen/reports/*.html | wc -l)" -eq 1 ]
}

@test "check_json_v2_report: takes the report of the Windows edition" {
    # The same file is compared with the Windows writer in windows/tests
    source "$ANZEN_DIR/lib/report_json_v2.sh"
    valid_v2 "$ANZEN_DIR/tests/fixtures/windows-v2.json"
    check_json_v2_report "$ANZEN_DIR/tests/fixtures/windows-v2.json" win1 host/win1 | cmp - "$ANZEN_DIR/tests/fixtures/windows-v2.json"
}

@test "check_json_v2_report: takes what the writer writes, refuses anything else" {
    FINDINGS_FILE="$T/findings"; : > "$FINDINGS_FILE"
    NO_COLOR=true QUIET=true ANZEN_VERSION=9.9.9 OS_PRETTY='Test "OS" \ 1'
    source "$ANZEN_DIR/lib/output.sh"; source "$ANZEN_DIR/lib/finding.sh"
    source "$ANZEN_DIR/lib/remediate.sh"; source "$ANZEN_DIR/lib/report_json_v2.sh"
    _hostname() { echo web1; }
    local good="$T/good.json" out="$T/out.json" n=0 e
    generate_json_v2_report "$good"                     # no findings
    check_json_v2_report "$good" web1 host/web1 | cmp - "$good"
    _f_module ssh
    section "SSH Configuration"
    f_evidence file '/etc/a "b" \c' $'caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80 del \x7f bad \xff\xc3'
    f_evidence_redacted api token
    f_cvss 3.1 10.0 CVSS:3.1/AV:N
    fail 'Root login "yes" \ allowed'; remedy "echo 'a\"b\\c'  # review first"
    f_asset cluster/prod; f_status error
    warn "Password login"; remedy "# Ask the owner"
    ok "Protocol 2"
    generate_json_v2_report "$good"; valid_v2 "$good"
    [ "$(grep -c '"check_id"' "$good")" -eq 3 ]
    check_json_v2_report "$good" web1 host/web1 | cmp - "$good"
    check_json_v2_report "$good" web1 host/10.0.0.7 > "$out"
    valid_v2 "$out"
    [ "$(grep -c '"asset_id": "host/10.0.0.7"' "$out")" -eq 3 ]
    grep -q '"asset_id": "cluster/prod"' "$out"
    ! grep -q '"asset_id": "host/web1"' "$out" || false
    # The report of another host
    ! check_json_v2_report "$good" web2 host/web2 > /dev/null || false
    local long; long=$(printf 'a%.0s' {1..300})   # cut in the check, must not hide the "!"
    while IFS= read -r e; do
        e=${e/\$LONG/$long!}
        sed "$e" "$good" > "$T/bad.json"
        ! cmp -s "$good" "$T/bad.json" || { echo "no change: $e"; return 1; }
        ! check_json_v2_report "$T/bad.json" web1 host/web1 > /dev/null || { echo "accepted: $e"; return 1; }
        n=$((n + 1))
    done <<'EDITS'
$d
$a x
1d
6d
2s/2.0/1.0/
4s/web1"/web2"/
4s/"hostname": "web1"/"hostname": "web2"/
5s/2/x/
7s/,$//
9s/$/,/
7s/"title": "/&"x": "/
7s/"title": "/&\\n/
7s/"severity": "[a-z]*"/"severity": "none"/
7s/"score": 10.0/"score": 10.5/
7s/"asset_id": "host\/web1"/"asset_id": "host\/web2"/
7s/"status": "fail"/"status": "fail", "status": "pass"/
7s/"status": "fail"/"status": "\\\\ail"/
7s/"iso_27001_control": \[[^]]*\]/"iso_27001_control": ["A.5.1", "A.5.1"]/
7s/, "requires_review": [a-z]*//
7s/"id": "[a-z-]*/&$LONG/
EDITS
    [ "$n" -eq 20 ]
    # What the run covered: the line before the findings, and nothing like it
    printf 'run\tssh\nrun\tmy-check\ncut\ta.b\ncut\ta.c\ncut\tnot a name\nnot_selected\ttls\nfailed\tcve\n' > "$FINDINGS_FILE.run"
    local cov="$T/coverage.json"
    generate_json_v2_report "$cov"; valid_v2 "$cov"
    [[ "$(sed -n 6p "$cov")" =~ ^'  "coverage": {"privileged": '(true|false)', "modules_run": ["ssh", "my_check"], "modules_not_selected": ["tls"], "modules_failed": ["cve"], "checks_cut": ["a.b", "a.c"]},'$ ]]
    check_json_v2_report "$cov" web1 host/web1 | cmp - "$cov"
    n=0
    while IFS= read -r e; do
        sed "$e" "$cov" > "$T/bad.json"
        ! cmp -s "$cov" "$T/bad.json" || { echo "no change: $e"; return 1; }
        ! check_json_v2_report "$T/bad.json" web1 host/web1 > /dev/null || { echo "accepted: $e"; return 1; }
        n=$((n + 1))
    done <<'EDITS'
6s/.*/&\n&/
6s/,$//
6{h;d};7{G}
6s/: \(true\|false\)/: "true"/
6s/"tls"/"ssh"/
6s/"a.c"/"a.b"/
6s/"a.c"/"ab"/
6s/"cve"/"CVE"/
6s/"cve"/"cve", /
6s/"modules_failed": [^ ]* //
6s/}/, "x": 1}/
EDITS
    [ "$n" -eq 11 ]
    : > "$FINDINGS_FILE"; : > "$FINDINGS_FILE.meta"
    generate_json_v2_report "$cov"                      # no findings
    check_json_v2_report "$cov" web1 host/web1 | cmp - "$cov"
    # Control and NUL bytes, invalid UTF-8
    local l k='"title": "'; l=$(sed -n 7p "$good")
    for e in '\001' '\000' '\377' '\300\200' '\355\240\200'; do
        { head -n 6 "$good"; printf '%s' "${l%%"$k"*}$k"; printf "$e"; printf '%s\n' "${l#*"$k"}"; tail -n +8 "$good"; } > "$T/bad.json"
        ! check_json_v2_report "$T/bad.json" web1 host/web1 > /dev/null || { echo "accepted: $e"; return 1; }
    done
}
