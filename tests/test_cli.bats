#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_cli.bats — Tests for anzen.sh argument handling and module wiring

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    OUT_DIR="$(mktemp -d)"
}

teardown() {
    rm -rf "$OUT_DIR"
}

@test "--version matches latest CHANGELOG entry" {
    run "$ANZEN_DIR/anzen.sh" --version
    [ "$status" -eq 0 ]
    latest=$(grep -m1 -oE '^## \[[0-9.]+\]' "$ANZEN_DIR/CHANGELOG.md" | tr -d '#[] ')
    [ "$output" = "anzen $latest" ]
}

@test "unknown --check module is rejected" {
    run "$ANZEN_DIR/anzen.sh" --check=nosuchmodule
    [ "$status" -eq 1 ]
    [[ "$output" == *"Unknown module: nosuchmodule"* ]]
}

@test "every lib/checks module is listed in ALL_MODULES" {
    mods=$(sed -n '/^ALL_MODULES=(/,/)/p' "$ANZEN_DIR/anzen.sh")
    for f in "$ANZEN_DIR"/lib/checks/*.sh; do
        name=$(basename "$f" .sh)
        [[ "$mods" == *"$name"* ]] || { echo "missing: $name"; return 1; }
    done
}

@test "every TUI module is listed in ALL_MODULES" {
    mods=$(sed -n '/^ALL_MODULES=(/,/)/p' "$ANZEN_DIR/anzen.sh")
    for name in $(sed -n '/^ALL_MODULES=(/,/^)/p' "$ANZEN_DIR/anzen-tui.sh" | grep -oE '^    [a-z_0-9]+ +"' | awk '{print $1}'); do
        [[ "$mods" == *"$name"* ]] || { echo "missing: $name"; return 1; }
    done
}

@test "--output= with several formats writes one file per extension" {
    run "$ANZEN_DIR/anzen.sh" --check=path_check --quiet --no-color --txt --json --output="$OUT_DIR/out.html"
    [ -f "$OUT_DIR/out.txt" ]
    [ -f "$OUT_DIR/out.json" ]
}

@test "--output= with one format uses the path as-is" {
    run "$ANZEN_DIR/anzen.sh" --check=path_check --quiet --no-color --json --output="$OUT_DIR/report.data"
    [ -f "$OUT_DIR/report.data" ]
}

@test "custom checks from CUSTOM_CHECKS_DIR run as modules" {
    mkdir -p "$OUT_DIR/cc"
    printf 'run_site_x_check() { section "Site X"; fail "site x broken"; }\n' > "$OUT_DIR/cc/site_x.sh"
    printf 'CUSTOM_CHECKS_DIR=%s\n' "$OUT_DIR/cc" > "$OUT_DIR/c.conf"
    chmod 600 "$OUT_DIR/c.conf"
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x --no-color
    [ "$status" -eq 1 ]
    [[ "$output" == *"site x broken"* ]]
}

@test "world-writable custom check is refused" {
    mkdir -p "$OUT_DIR/cc"
    printf 'run_evil_check() { fail "should not run"; }\n' > "$OUT_DIR/cc/evil.sh"
    chmod 666 "$OUT_DIR/cc/evil.sh"
    printf 'CUSTOM_CHECKS_DIR=%s\n' "$OUT_DIR/cc" > "$OUT_DIR/c.conf"
    chmod 600 "$OUT_DIR/c.conf"
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=evil --no-color
    [ "$status" -eq 1 ]
    [[ "$output" == *"Unknown module: evil"* ]]
    [[ "$output" != *"should not run"* ]]
}

@test "--dashboard without a history dir fails" {
    run "$ANZEN_DIR/anzen.sh" --dashboard="$OUT_DIR/d.html"
    [ "$status" -eq 1 ]
}

@test "files: world-readable shadow is FAIL, stricter-than-expected is OK" {
    run bash -c '
        source "'"$ANZEN_DIR"'/lib/output.sh"; FINDINGS_FILE=$(mktemp); QUIET=true
        source "'"$ANZEN_DIR"'/lib/checks/files.sh"
        d=$(mktemp -d); touch $d/s1 $d/s2 $d/s3
        chmod 644 $d/s1; chmod 000 $d/s2; chmod 650 $d/s3
        eval "$(sed -n "/_check_perm() {/,/^    }/p" "'"$ANZEN_DIR"'/lib/checks/files.sh")"
        _check_perm $d/s1 640; _check_perm $d/s2 640; _check_perm $d/s3 640
        cut -f1 "$FINDINGS_FILE" | tr "\n" " "'
    [[ "$output" == *"FAIL OK WARN"* ]]
}

@test "JSON report lists module durations and stays valid" {
    run "$ANZEN_DIR/anzen.sh" --check=path_check --check=kernel --quiet --no-color --json --output="$OUT_DIR/r.json"
    grep -qE '^  "durations": \{"path_check": [0-9]+, "kernel": [0-9]+\},$' "$OUT_DIR/r.json"
    python3 -m json.tool "$OUT_DIR/r.json" >/dev/null
}

@test "--debug writes a private trace with file:line, never to stderr" {
    # Read-only reports dir (as after a sudo run): falls back to a temp file
    cp -r "$ANZEN_DIR" "$OUT_DIR/a" && rm -rf "$OUT_DIR/a/reports" && mkdir "$OUT_DIR/a/reports" && chmod 555 "$OUT_DIR/a/reports"
    run bash -c "'$OUT_DIR/a/anzen.sh' --check=path_check --debug --no-color 2>&1 >/dev/null"
    log=$(sed -n 's/^Debug trace: //p' <<< "$output")
    [ -f "$log" ]
    [ "$(stat -c %a "$log")" = 600 ]
    grep -q '^+ path_check.sh:[0-9]* run_path_check_check: ' "$log"
    [ "$(grep -c '^+' <<< "$output")" -eq 0 ]
    rm -f "$log"
}

@test "--check run is not saved to HISTORY_DIR unless --history= is given" {
    printf 'HISTORY_DIR=%s/hist\n' "$OUT_DIR" > "$OUT_DIR/c.conf"; chmod 600 "$OUT_DIR/c.conf"
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=path_check --no-color
    [[ "$output" == *"Partial run (--check): not saved to history"* ]]
    [ ! -d "$OUT_DIR/hist" ] || [ -z "$(ls -A "$OUT_DIR/hist")" ]
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --history="$OUT_DIR/hist" --check=path_check --no-color
    [ "$(ls "$OUT_DIR"/hist/*/*.json | wc -l)" -eq 1 ]
}

@test "--offline makes no public-IP lookup" {
    run "$ANZEN_DIR/anzen.sh" --check=system --offline --no-color --json --output="$OUT_DIR/o.json"
    grep -q '"public_ip": "unavailable (--offline)"' "$OUT_DIR/o.json"
}

@test "PLUGINS enables catalogue plugins by name; unknown names warn" {
    owner=$(stat -c %U "$ANZEN_DIR/plugins/backup_age.sh")
    [ "$owner" = "$(id -un)" ] || [ "$owner" = root ] || skip "checkout owned by $owner: plugins are refused (by design)"
    printf 'PLUGINS="backup_age nope"\nBACKUP_AGE_PATHS="%s:1"\n' "$OUT_DIR" > "$OUT_DIR/c.conf"
    chmod 600 "$OUT_DIR/c.conf"
    touch "$OUT_DIR/fresh"
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=backup_age --no-color
    [ "$status" -eq 0 ]
    [[ "$output" == *"Newest backup in $OUT_DIR is 0 hours old"* ]]
    [[ "$output" == *"Unknown plugin 'nope'"*"backup_age"* ]]
}

@test "a custom check named like a loaded module is skipped, not run twice" {
    mkdir -p "$OUT_DIR/cc"
    printf 'run_ssh_check() { section "SSH Configuration"; fail "fake ssh check"; }\n' > "$OUT_DIR/cc/ssh.sh"
    printf 'CUSTOM_CHECKS_DIR=%s\n' "$OUT_DIR/cc" > "$OUT_DIR/c.conf"
    chmod 600 "$OUT_DIR/c.conf"
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=ssh --no-color
    [[ "$output" == *"module 'ssh' is already loaded — skipping"* ]]
    [[ "$output" != *"fake ssh check"* ]]
}

# _custom NAME BODY — a custom module for --check=NAME, config in $OUT_DIR/c.conf
_custom() {
    mkdir -p "$OUT_DIR/cc"
    printf 'run_%s_check() { section "Site X"; %s; }\n' "$1" "$2" > "$OUT_DIR/cc/$1.sh"
    printf 'CUSTOM_CHECKS_DIR=%s\n' "$OUT_DIR/cc" > "$OUT_DIR/c.conf"
    chmod 600 "$OUT_DIR/c.conf"
}

@test "no temp dir, or findings that could not be written: an error, not a clean score" {
    _custom site_x 'rm "$FINDINGS_FILE"; mkdir "$FINDINGS_FILE"; fail "lost"'
    local p
    for p in "" --parallel; do
        run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x --json --output="$OUT_DIR/r.json" $p
        [ "$status" -eq 1 ]
        [[ "$output" == *"ERROR: findings were lost"* ]]
        [[ "$output" != *"Score:"* ]] && [ ! -e "$OUT_DIR/r.json" ]
    done
    mkdir "$OUT_DIR/bin"; printf '#!/bin/sh\nexit 1\n' > "$OUT_DIR/bin/mktemp"; chmod +x "$OUT_DIR/bin/mktemp"
    cd "$OUT_DIR"
    PATH="$OUT_DIR/bin:$PATH" run "$ANZEN_DIR/anzen.sh" --check=path_check
    [ "$status" -eq 1 ]
    [[ "$output" != *"Score:"* ]] && [ ! -e .meta ]
}

@test "a module that dies is named, also with --parallel" {
    _custom site_x 'ok "one"; exit 0'
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x --parallel
    [[ "$output" == *"did not run to the end, their findings are missing: site_x"* ]]
}

@test "a report that cannot be written is an error, not a path to nothing" {
    _custom site_x 'ok "fine"'
    local f
    for f in html txt json json-v2 sarif csv; do
        run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x --"$f" --output=/dev/full
        [ "$status" -eq 1 ] || { echo "$f: $status $output"; false; }
        [[ "$output" == *"ERROR: could not write the "*" report to /dev/full"* ]]
    done
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x --json --output="$OUT_DIR/r.json"
    [ "$status" -eq 0 ]
    [[ "$output" == *"  JSON      : $OUT_DIR/r.json"* ]]
}

@test "--diff exits 2 on a regression, also together with --baseline" {
    cp -r "$ANZEN_DIR" "$OUT_DIR/anzen"; rm -rf "$OUT_DIR/anzen/reports"
    _custom site_x 'fail "one"'
    local a=("$OUT_DIR/anzen/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x --no-color)
    # The first --baseline --diff has nothing to compare with
    run "${a[@]}" --baseline --diff; [ "$status" -eq 1 ]
    run "${a[@]}" --diff; [ "$status" -eq 1 ]
    _custom site_x 'fail "one"; fail "two"'
    run "${a[@]}" --baseline --diff
    [ "$status" -eq 2 ]
    [[ "$output" == *"+ two"* ]]
    run "${a[@]}" --diff; [ "$status" -eq 1 ]
    # A module that did not run has fixed nothing
    run "${a[@]/site_x/path_check}" --diff
    [[ "$output" != *"RESOLVED"* && "$output" == *"fixed findings are not listed"* ]]
    # Nowhere to write: the old baseline stays, exit 1
    _custom site_x 'ok "one"'
    mkdir "$OUT_DIR/anzen/reports/.baseline.json.tmp"
    run "${a[@]}" --baseline; [ "$status" -eq 1 ]
    grep -q '"message": "two"' "$OUT_DIR/anzen/reports/.baseline.json"
}

@test "--config=FILE is used instead of anzen.conf" {
    cp -r "$ANZEN_DIR" "$OUT_DIR/anzen"
    _custom site_x 'ok "from --config"'
    mkdir "$OUT_DIR/cc2"; printf 'run_site_x_check() { section X; ok "from anzen.conf"; }\n' > "$OUT_DIR/cc2/site_x.sh"
    printf 'CUSTOM_CHECKS_DIR=%s\n' "$OUT_DIR/cc2" > "$OUT_DIR/anzen/anzen.conf"; chmod 600 "$OUT_DIR/anzen/anzen.conf"
    run "$OUT_DIR/anzen/anzen.sh" --config="$OUT_DIR/c.conf" --check=site_x
    [[ "$output" == *"from --config"* ]]
    [[ "$output" == *"anzen.conf is not read"* ]]
    run "$OUT_DIR/anzen/anzen.sh" --check=site_x
    [[ "$output" == *"from anzen.conf"* ]]
}

@test "--schedule: keeps other fleets, passes --offline on, refuses a bad time, reports a failed crontab" {
    mkdir "$OUT_DIR/bin"
    cat > "$OUT_DIR/bin/crontab" <<SH
#!/bin/sh
[ -e "$OUT_DIR/broken" ] && exit 1
if [ "\$1" = -l ]; then cat "$OUT_DIR/tab" 2>/dev/null; else cat > "$OUT_DIR/tab.new"; mv "$OUT_DIR/tab.new" "$OUT_DIR/tab"; fi
SH
    chmod +x "$OUT_DIR/bin/crontab"; PATH="$OUT_DIR/bin:$PATH"
    "$ANZEN_DIR/anzen.sh" --remote=web1,web2 --schedule=daily
    "$ANZEN_DIR/anzen.sh" --remote=localhost --schedule=daily
    "$ANZEN_DIR/anzen.sh" --remote=web1 --schedule=daily
    "$ANZEN_DIR/anzen.sh" --schedule=weekly:04:30 --offline --history="$OUT_DIR/a%b"
    [ "$(grep -c anzen.sh "$OUT_DIR/tab")" -eq 4 ]
    grep -q '^30 04 \* \* 1 .* --offline 2>&1 | logger -t anzen # anzen:local$' "$OUT_DIR/tab"
    grep -qF 'a\%b' "$OUT_DIR/tab"
    "$ANZEN_DIR/anzen.sh" --remote=web1 --schedule=daily:07:00
    [ "$(grep -c anzen.sh "$OUT_DIR/tab")" -eq 4 ]
    local t
    for t in daily:25:00 daily:7 daily:07:60 hourly; do
        run "$ANZEN_DIR/anzen.sh" --schedule=$t
        [ "$status" -eq 1 ] && [[ "$output" == *"Invalid schedule"* ]]
    done
    [ "$(grep -c anzen.sh "$OUT_DIR/tab")" -eq 4 ]
    touch "$OUT_DIR/broken"
    run "$ANZEN_DIR/anzen.sh" --schedule=daily
    [ "$status" -eq 1 ] && [[ "$output" == *"nothing is scheduled"* ]]
}

@test "--remote-pentest: reports come back, anzen.conf and old reports stay here" {
    cp -r "$ANZEN_DIR" "$OUT_DIR/anzen"; rm -rf "$OUT_DIR/anzen/reports"
    mkdir "$OUT_DIR/bin" "$OUT_DIR/anzen/reports"
    echo secret > "$OUT_DIR/anzen/reports/old.txt"
    echo 'HEARTBEAT_URL=http://127.0.0.1:1/secret' > "$OUT_DIR/anzen/anzen.conf"; chmod 600 "$OUT_DIR/anzen/anzen.conf"
    cat > "$OUT_DIR/bin/ssh" <<SH
#!/bin/bash
shift
case "\$*" in "bash "*) d=\${*#bash }; ls -a "\${d%%/anzen.sh*}" "\${d%%/anzen.sh*}/reports" > "$OUT_DIR/sent" 2>&1 ;; esac
exec bash -c "\$*"
SH
    chmod +x "$OUT_DIR/bin/ssh"; PATH="$OUT_DIR/bin:$PATH"
    # Nothing listens there: the run is short
    run "$OUT_DIR/anzen/anzen.sh" --remote-pentest=vps --target=http://127.0.0.1:1 --json --output="$OUT_DIR/p.json" --quiet
    grep -q '"findings"' "$OUT_DIR/p.json" || { echo "$output"; false; }
    grep -qx anzen.sh "$OUT_DIR/sent"
    ! grep -qx 'anzen.conf\|old.txt' "$OUT_DIR/sent" || false
    run "$OUT_DIR/anzen/anzen.sh" --remote-pentest=vps --target=http://127.0.0.1:1 --html --txt --quiet
    ls "$OUT_DIR"/anzen/reports/anzen_*.html "$OUT_DIR"/anzen/reports/anzen_*.txt
}

@test "--check of a module in EXCLUDE_CHECKS says that it did not run" {
    printf 'EXCLUDE_CHECKS="ssh kernel"\n' > "$OUT_DIR/c.conf"; chmod 600 "$OUT_DIR/c.conf"
    run "$ANZEN_DIR/anzen.sh" --config="$OUT_DIR/c.conf" --check=kernel
    [[ "$output" == *"[WARN] Module kernel not run, it is in EXCLUDE_CHECKS"* ]]
}

@test "--parallel: the public IP reaches the report header" {
    mkdir "$OUT_DIR/bin"; printf '#!/bin/sh\necho 192.0.2.7\n' > "$OUT_DIR/bin/curl"; chmod +x "$OUT_DIR/bin/curl"
    PATH="$OUT_DIR/bin:$PATH" run "$ANZEN_DIR/anzen.sh" --check=system --parallel --json --output="$OUT_DIR/r.json"
    grep -q '^  "public_ip": "192.0.2.7",$' "$OUT_DIR/r.json"
}

@test "a notification that fails is a warning" {
    source "$ANZEN_DIR/lib/notify.sh"
    curl() { cat > /dev/null; [[ " $* " == *" -m "* ]] || echo "no time limit"; return 22; }
    NOTIFY_CMD="" NOTIFY_NTFY_URL=https://ntfy.example.com/t run notify_run 1 80 "" h
    [ "$status" -eq 0 ]
    [ "$output" = "[WARN] Notification to NOTIFY_NTFY_URL failed" ]
}
