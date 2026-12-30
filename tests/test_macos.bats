#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_macos.bats — macOS edition against stub macOS commands. CI also runs
# this file under Bash 3.2 (the version macOS ships) and the script for real on
# a macOS runner.

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    STUBS="$ANZEN_DIR/tests/macos/stubs"
    export STUB_FIXTURES="$ANZEN_DIR/tests/fixtures"
    export ANZEN_SOCKETFILTERFW="$STUBS/socketfilterfw"
    export PATH="$STUBS:$PATH" NO_COLOR=1
    # Test keychain path must exist for the System Roots check
    export HOME="$BATS_TEST_TMPDIR"
}

mac() { run bash "$ANZEN_DIR/macos/anzen-macos.sh" "$@"; }

@test "macos: --version and --list" {
    mac --version
    [[ "$output" == "anzen-macos "* ]]
    mac --list
    [[ "$output" == *truststore* ]]
}

@test "macos: unknown module is rejected" {
    mac --check=nope
    [ "$status" -eq 1 ]
    [[ "$output" == *"Unknown module: nope"* ]]
}

@test "macos: insecure test Mac produces the expected FAILs" {
    mac --check=filevault --check=sip --check=gatekeeper --check=accounts --check=updates
    [ "$status" -eq 1 ]
    [[ "$output" == *"[FAIL] FileVault is off"* ]]
    [[ "$output" == *"[FAIL] System Integrity Protection disabled"* ]]
    [[ "$output" == *"[FAIL] Gatekeeper disabled"* ]]
    [[ "$output" == *"[FAIL] Automatic login enabled for 'demo'"* ]]
    [[ "$output" == *"[WARN] Guest account enabled"* ]]
    [[ "$output" == *"[FAIL] CriticalUpdateInstall disabled"* ]]
    [[ "$output" == *"[WARN] 2 recommended update(s) available"* ]]
    [[ "$output" == *"[WARN] 3 administrator accounts"* ]]
}

@test "macos: secure settings are OK" {
    STUB_FILEVAULT=On STUB_SIP=enabled STUB_GATEKEEPER=enabled mac --check=filevault --check=sip --check=gatekeeper
    [ "$status" -eq 0 ]
    [[ "$output" == *"[ OK ] FileVault is on"* ]]
    [[ "$output" == *"[ OK ] System Integrity Protection enabled"* ]]
}

@test "macos: firewall and sharing services" {
    mac --check=firewall --check=sharing
    [[ "$output" == *"[WARN] Application firewall disabled"* ]]
    [[ "$output" == *"[WARN] Stealth mode disabled"* ]]
    [[ "$output" == *"Remote Login (SSH) is listening on all interfaces (port 22)"* ]]
    [[ "$output" == *"Screen Sharing / Remote Management (VNC) is listening"* ]]
    [[ "$output" != *"Printer Sharing"* ]]   # 631 only on 127.0.0.1
}

@test "macos: uptime is read from the sec field of kern.boottime" {
    mac --check=system
    [[ "$output" == *"Uptime: 50 days"* ]]
    [[ "$output" == *"[WARN] System not restarted for 50 days"* ]]
}

@test "macos: the sealed system volume is skipped, the Data volume is checked" {
    mac --check=system
    [[ "$output" == *"[FAIL] Disk /System/Volumes/Data: 97% used"* ]]
    [[ "$output" != *"Disk /: "* ]]
    [[ "$output" != *"System/Volumes/VM"* ]]
}

# Fake keychain file and an up-to-date cert.pem (only ISRG) unless a test overrides it
ts_env() {
    touch "$BATS_TEST_TMPDIR/SystemRoots.keychain"
    export ANZEN_SYSTEM_ROOTS_KEYCHAIN="$BATS_TEST_TMPDIR/SystemRoots.keychain"
    touch "$BATS_TEST_TMPDIR/System.keychain"
    export ANZEN_SYSTEM_KEYCHAIN="$BATS_TEST_TMPDIR/System.keychain"
    cp "$STUB_FIXTURES/isrg-root-x1.pem" "$BATS_TEST_TMPDIR/cert.pem"
    export ANZEN_CERT_PEM="$BATS_TEST_TMPDIR/cert.pem"
    # Hermetic on a real Mac too: no Homebrew bundles, certifi or Java
    export ANZEN_HOMEBREW_BUNDLES="" ANZEN_CHECK_RUNTIMES=0
    # and no real System keychain: point HOME at the temp dir (done in setup)
}

@test "macos: distrusted root in System Roots is INFO, not FAIL (Apple blocks it in TLS)" {
    ts_env
    mac --check=truststore
    [ "$status" -eq 0 ]
    [[ "$output" == *"[INFO] emSign ECC Root CA - G3 (distrusted root) is in SystemRoots.keychain"*"Apple blocks the compromised chain in TLS"* ]]
    [[ "$output" == *"[INFO] AAA Certificate Services"* ]]
    [[ "$output" != *"[FAIL]"* ]]
}

@test "macos: distrusted root added to the System keychain is a FAIL" {
    ts_env
    STUB_ADDED=1 mac --check=truststore --output="$BATS_TEST_TMPDIR/r.json"
    [ "$status" -eq 1 ]
    [[ "$output" == *"[FAIL] Distrusted certificate added to System.keychain: emSign ECC Root CA - G3"* ]]
    grep -q 'sudo security delete-certificate -Z 3043FA4FF257DCA0C380EE2E58EA78B23FE6BBC1' "$BATS_TEST_TMPDIR/r.json"
}

@test "macos: /etc/ssl/cert.pem with the distrusted roots is FAIL/WARN (curl, git, openssl)" {
    ts_env
    cat "$STUB_FIXTURES/emsign-ecc-root-g3.pem" "$STUB_FIXTURES/aaa-certificate-services.pem" >> "$ANZEN_CERT_PEM"
    mac --check=truststore
    [ "$status" -eq 1 ]
    [[ "$output" == *"[FAIL] Distrusted certificate in $ANZEN_CERT_PEM (used by curl, git, openssl): emSign ECC Root CA - G3"* ]]
    [[ "$output" == *"[WARN] Distrusted certificate in $ANZEN_CERT_PEM (used by curl, git, openssl): AAA Certificate Services"* ]]
}

@test "macos: JSON report has the shared layout and IDs match the Linux edition" {
    mac --check=filevault --output="$BATS_TEST_TMPDIR/r.json"
    grep -q '^  "summary": {"fail": 1, ' "$BATS_TEST_TMPDIR/r.json"
    line=$(grep '"level": "FAIL"' "$BATS_TEST_TMPDIR/r.json")
    id=$(sed -E 's/.*"id": "([^"]+)".*/\1/' <<< "$line")
    # Same ID as lib/output.sh computes for the same section and message
    msg="FileVault is off — the disk is readable by anyone with physical access"
    expected=$(bash -c "source '$ANZEN_DIR/lib/output.sh' 2>/dev/null; _finding_id 'FileVault' '$msg'")
    [ "$id" = "$expected" ]
}

@test "macos: accepted risk turns the FAIL into INFO" {
    expected=$(bash -c "source '$ANZEN_DIR/lib/output.sh' 2>/dev/null; _finding_id 'Gatekeeper' 'Gatekeeper disabled — unsigned apps run without checks'")
    printf '%s 2999-01-01 lab machine\n' "$expected" > "$BATS_TEST_TMPDIR/accept"
    mac --check=gatekeeper --accept="$BATS_TEST_TMPDIR/accept"
    [ "$status" -eq 0 ]
    [[ "$output" == *"accepted until 2999-01-01: lab machine"* ]]
}

@test "macos: trust-store summary counts certificates read from bundles" {
    ts_env
    mac --check=truststore
    [[ "$output" == *"[ OK ] No distrusted CA certificates trusted ("*" certificates checked)"* ]]
    [[ "$output" != *"No certificate stores found to check"* ]]
}

@test "macos: stale XProtect definitions are a WARN" {
    local x="$BATS_TEST_TMPDIR/cs" old
    mkdir -p "$x/XProtect.bundle/Contents"
    touch "$x/XProtect.bundle/Contents/Info.plist"
    ANZEN_XPROTECT_DIR="$x" mac --check=xprotect
    [[ "$output" == *"[ OK ] XProtect definitions last updated 0 days ago"* ]]
    old=$(date -d '-90 days' +%Y%m%d%H%M 2>/dev/null || date -v-90d +%Y%m%d%H%M)
    touch -t "$old" "$x/XProtect.bundle/Contents/Info.plist"
    ANZEN_XPROTECT_DIR="$x" mac --check=xprotect
    [[ "$output" == *"[WARN] XProtect definitions last updated 90 days ago"* ]]
}

@test "macos: launch daemons writable by users or unsigned are flagged" {
    local t="$BATS_TEST_TMPDIR" d="$BATS_TEST_TMPDIR/LaunchDaemons"
    mkdir -p "$d" "$t/bin"
    printf '#!/bin/sh\n' > "$t/bin/good"; printf '#!/bin/sh\n' > "$t/bin/unsigned-tool"; printf '#!/bin/sh\n' > "$t/bin/open"
    chmod 755 "$t/bin/good" "$t/bin/unsigned-tool"; chmod 777 "$t/bin/open"
    echo "Program=$t/bin/good" > "$d/com.example.good.plist"
    echo "ProgramArguments.0=$t/bin/unsigned-tool" > "$d/com.example.unsigned.plist"
    echo "Program=$t/bin/open" > "$d/com.example.open.plist"
    echo "Program=$t/bin/good" > "$d/com.example.loose.plist"
    chmod 644 "$d"/*.plist; chmod 666 "$d/com.example.loose.plist"
    ANZEN_LAUNCHD_DIRS="$d" ANZEN_ROOT_UID="$(id -u)" mac --check=launchd
    [ "$status" -eq 1 ]
    [[ "$output" == *"[WARN] Launch daemon com.example.unsigned runs an unsigned program: $t/bin/unsigned-tool"* ]]
    [[ "$output" == *"[FAIL] Launch daemon com.example.open runs a program non-root users can change: $t/bin/open"* ]]
    [[ "$output" == *"[FAIL] Launch daemon plist writable by non-root users: $d/com.example.loose.plist"* ]]
    [[ "$output" != *"com.example.good"* ]]
    ANZEN_LAUNCHD_DIRS="$t/none" mac --check=launchd
    [[ "$output" == *"[ OK ] No unsigned or user-writable launch agents and daemons (0 files)"* ]]
}

@test "macos: third-party kexts, system extensions and profiles" {
    mac --check=extensions --check=profiles
    [[ "$output" == *"[WARN] Third-party kernel extensions loaded (1 kexts)"* ]]
    [[ "$output" == *"Kernel extensions: com.example.vpn.driver"* ]]
    [[ "$output" != *"com.apple.kpi"* ]]
    [[ "$output" == *"System extensions: com.example.filter"* ]]
    [[ "$output" == *"Not enrolled in MDM"* ]]
}

@test "macos: screen lock per user" {
    mac --check=screenlock
    [[ "$output" == *"[WARN] Screen lock off for '"*"' — waking the screen asks for no password"* ]]
    [[ "$output" == *"[WARN] Screen never locks by itself for '"*"' (screen saver and display sleep off)"* ]]
    STUB_LOCK="screenLock delay is 600 seconds" STUB_IDLE=3600 STUB_DS=45 mac --check=screenlock
    [[ "$output" == *"[WARN] Password asked only 600 seconds after the screen saver starts for '"* ]]
    [[ "$output" == *"[WARN] Screen locks by itself only after 45 minutes for '"* ]]
    STUB_LOCK="screenLock delay is immediate" STUB_IDLE=300 STUB_DS=10 mac --check=screenlock
    [[ "$output" == *"[ OK ] Password required immediately after sleep or screen saver for '"* ]]
    [[ "$output" == *"[ OK ] Screen saver or display sleep after 5 minutes for '"* ]]
    [[ "$output" != *"[WARN] Screen"* ]]
    [[ "$output" != *"[WARN] Password"* ]]
}

@test "macos: HTML, TXT and SARIF reports from the shared generators" {
    local o="$BATS_TEST_TMPDIR/out.json"
    mac --check=filevault --check=accounts --json --html --txt --sarif --output="$o"
    [ "$status" -eq 1 ]
    [ -s "$BATS_TEST_TMPDIR/out.json" ]
    grep -q 'macOS Security Audit' "$BATS_TEST_TMPDIR/out.html"
    grep -q 'FileVault is off' "$BATS_TEST_TMPDIR/out.html"
    grep -q 'macOS Security Audit Report' "$BATS_TEST_TMPDIR/out.txt"
    # grep, not python: the Bash 3.2 CI image has no python3
    grep -q '"version": "2.1.0"' "$BATS_TEST_TMPDIR/out.sarif.json"
    grep -q '"results": \[{"ruleId":"filevault","level":"error"' "$BATS_TEST_TMPDIR/out.sarif.json"
    # --output alone still means JSON
    mac --check=filevault --output="$BATS_TEST_TMPDIR/only.json"
    grep -q '^  "summary": {"fail": 1,' "$BATS_TEST_TMPDIR/only.json"
}

@test "macos: inventory and CSV report" {
    mac --check=inventory --check=filevault --csv --output="$BATS_TEST_TMPDIR/inv.csv"
    [[ "$output" == *"Hardware: Mac15,3"* ]]
    [[ "$output" == *"Serial number: C02TEST0000"* ]]
    [[ "$output" == *"CPU: Apple M3 (8 threads)"* ]]
    [[ "$output" == *"Memory: 16.0 GiB"* ]]
    grep -q '^host,date,level,section,id,message,remedy,controls' "$BATS_TEST_TMPDIR/inv.csv"
    grep -q '"FileVault is off — the disk is readable by anyone with physical access","sudo fdesetup enable","NIST SC-28; CIS 3.11"' "$BATS_TEST_TMPDIR/inv.csv"
}

@test "macos: supply-chain indicators — malware server connection and loader files" {
    local t="$BATS_TEST_TMPDIR" k='	'
    mkdir -p "$t/Users/a/app/.claude" "$t/Users/a/site/.vscode" "$t/Users/a/ok/.vscode" "$t/Users/a/Library/x/.vscode"
    echo 'evil()' > "$t/Users/a/app/.claude/setup.mjs"
    echo 'other()' > "$t/Users/a/site/.vscode/setup.mjs"
    echo '{"tasks":[{"command":"node .vscode/setup.mjs"}]}' > "$t/Users/a/site/.vscode/tasks.json"
    echo 'mine()' > "$t/Users/a/ok/.vscode/setup.mjs"
    echo 'evil()' > "$t/Users/a/Library/x/.vscode/setup.mjs"
    local sum; sum=$( (shasum -a 256 "$t/Users/a/app/.claude/setup.mjs" 2>/dev/null || sha256sum "$t/Users/a/app/.claude/setup.mjs") | cut -d' ' -f1)
    printf '%s\n' "ip${k}203.0.113.66${k}test-2026${k}exfiltration server${k}https://example.com/a" \
        "sha256${k}${sum}${k}test-2026${k}setup.mjs (loader)${k}https://example.com/a" > "$t/ioc.tsv"
    ANZEN_IOC_FILE="$t/ioc.tsv" ANZEN_IOC_SCAN_DIRS="$t/Users" STUB_PEER=203.0.113.66.8080 mac --check=compromise
    [[ "$output" == *"[FAIL] Connection to a known malware server: 203.0.113.66 (test-2026, exfiltration server)"* ]]
    [[ "$output" == *"[FAIL] Known malware file: $t/Users/a/app/.claude/setup.mjs (test-2026, setup.mjs (loader))"* ]]
    [[ "$output" == *"[WARN] Editor settings start a setup.mjs loader, as the ChainDrop worm does: $t/Users/a/site/.vscode/tasks.json"* ]]
    [[ "$output" != *"/ok/.vscode"* ]]
    [[ "$output" != *"/Library/x"* ]]
    # Clean Mac, shipped list
    ANZEN_IOC_SCAN_DIRS="$t/Users/a/ok" STUB_PEER=198.51.100.3.443 mac --check=compromise
    [[ "$output" == *"[ OK ] No known malware servers or loader files (supply-chain indicators)"* ]]
}

# ── --json-v2 ────────────────────────────────────────────────────────────────

# v2_finding TEXT — the finding line of $V2 that contains TEXT (one line per finding)
v2_finding() { grep -F -- "$1" "$V2" | head -1; }

# v2_valid FILE — against the schemas, where python3 is there (not in the Bash 3.2 image)
v2_valid() {
    command -v python3 >/dev/null 2>&1 || { grep -q '^  "schema_version": "2.0",' "$1"; return; }
    python3 - "$ANZEN_DIR/schema" "$1" <<'PY'
import json, sys
load = lambda p: json.loads(open(p, "rb").read().decode("utf-8"))
doc = load(sys.argv[2])
assert doc["schema_version"] == "2.0"
try:
    import jsonschema
except ImportError:
    sys.exit(0)
env, finding = (load("%s/%s-v2.schema.json" % (sys.argv[1], n)) for n in ("report", "finding"))
env["properties"]["findings"]["items"] = finding   # the $ref, without a resolver
jsonschema.Draft202012Validator(env).validate(doc)
PY
}

@test "macos v2: full run is valid, every check has an ID, v1 stays the same" {
    ts_env
    export STUB_ADDED=1 ANZEN_IOC_SCAN_DIRS="$BATS_TEST_TMPDIR" ANZEN_LAUNCHD_DIRS="$BATS_TEST_TMPDIR/none" ANZEN_USERS_DIR="$BATS_TEST_TMPDIR/none"
    local o="$BATS_TEST_TMPDIR/out" plain
    mac --json --output="$o.v1.json"
    plain=$(printf '%s\n' "$output" | grep '^\[')
    mac --json --json-v2 --output="$o.json"
    [ "$status" -eq 1 ]
    [ "$(printf '%s\n' "$output" | grep '^\[')" = "$plain" ]
    [[ "$output" != *"metadata ignored"* ]]
    [ "$(grep -v '"date"' "$o.v1.json")" = "$(grep -v '"date"' "$o.json")" ]
    V2="$o.v2.json"
    v2_valid "$V2"
    grep -qE '^  "coverage": \{"privileged": (true|false), "modules_run": \["system", .*"compromise"\], "modules_not_selected": \[\], "modules_failed": \[\], "checks_cut": \[\]\},$' "$V2"
    grep -q '"asset": {"asset_id": "host/[^"]*", "hostname": "[^"]*", "os": "macOS 15.1"' "$V2"
    ! grep -F '.other"' "$V2" || false
    [[ "$(v2_finding 'macos.filevault.enabled')" == *'"module": "filevault"'*'"status": "fail", "severity": "high"'*'"source": "fdesetup status", "value": "FileVault is Off."'*'"requires_review": true'* ]]
    [[ "$(v2_finding '"check_id": "system.disk.usage"')" == *'"type": "mount", "name": "/System/Volumes/Data"'* ]]
    # Benchmark sections of Ubuntu are not for a Mac
    ! grep -F 'CIS Ubuntu' "$V2" || false
    # Same ID in both reports
    local id; id=$(v2_finding 'macos.filevault.enabled' | sed -E 's/.*"id": "([^"]+)".*/\1/')
    grep -qF "\"id\": \"$id\", \"level\": \"FAIL\"" "$o.json"
}

@test "macos v2: advice is a manual step, a command is a bash step" {
    ts_env
    export STUB_ADDED=1 ANZEN_LAUNCHD_DIRS="$BATS_TEST_TMPDIR/none"
    cat "$STUB_FIXTURES/emsign-ecc-root-g3.pem" >> "$ANZEN_CERT_PEM"
    V2="$BATS_TEST_TMPDIR/r.json"
    mac --check=sip --check=gatekeeper --check=sharing --check=accounts --check=screenlock --check=updates --check=system --check=truststore --json-v2 --output="$V2"
    v2_valid "$V2"
    grep -q '"modules_run": \["system", "updates", .*"modules_not_selected": \["inventory", "xprotect", ' "$V2"
    [[ "$(v2_finding 'macos.sip.enabled')" == *'"type": "manual", "text": "Boot into Recovery, then: csrutil enable"'* ]]
    [[ "$(v2_finding 'macos.gatekeeper.enabled')" == *'"type": "manual", "text": "System Settings → Privacy & Security → '* ]]
    [[ "$(v2_finding 'macos.system.restart')" == *'"command": "sudo shutdown -r now", "requires_review": true'* ]]
    [[ "$(v2_finding 'packages.updates.unclassified')" == *'--restart", "requires_review": true'* ]]
    [[ "$(v2_finding 'used by curl, git, openssl')" == *'"type": "manual", "text": "sudo cp '* ]]
    [[ "$(v2_finding 'added to System.keychain')" == *'"command": "sudo security delete-certificate'* ]]
    # Whatever is a command starts with a program
    ! grep -oE '"command": "[^"]*' "$V2" | grep -vE '"command": "(sudo|echo|lsof|codesign|brew|pip3) ' || false
}

@test "macos v2: checks that could not run are errors, never a pass" {
    local b="$BATS_TEST_TMPDIR/bin" c m
    mkdir -p "$b"
    # Every tool is there but fails without output
    for c in fdesetup csrutil spctl netstat kmutil sysadminctl dscl defaults sysctl df security pmset; do
        printf '#!/bin/sh\nexit 1\n' > "$b/$c"; chmod +x "$b/$c"
    done
    printf '#!/bin/sh\nexit 1\n' > "$b/fw"; chmod +x "$b/fw"
    touch "$BATS_TEST_TMPDIR/roots.keychain"
    export ANZEN_SYSTEM_ROOTS_KEYCHAIN="$BATS_TEST_TMPDIR/roots.keychain" ANZEN_CERT_PEM=/nonexistent ANZEN_HOMEBREW_BUNDLES="" ANZEN_CHECK_RUNTIMES=0
    export ANZEN_XPROTECT_DIR=/nonexistent ANZEN_IOC_SCAN_DIRS=/nonexistent ANZEN_USERS_DIR=/nonexistent
    V2="$BATS_TEST_TMPDIR/r.json"
    PATH="$b:$PATH" ANZEN_SOCKETFILTERFW="$b/fw" mac --json-v2 --output="$V2" \
        --check=system --check=updates --check=xprotect --check=filevault --check=sip --check=gatekeeper --check=firewall \
        --check=sharing --check=ssh --check=extensions --check=truststore --check=compromise
    v2_valid "$V2"
    ! grep -F '"status": "pass"' "$V2" || false
    ! grep -F '.other"' "$V2" || false
    for m in system updates xprotect filevault sip gatekeeper firewall sharing ssh extensions truststore compromise; do
        grep -qF "\"module\": \"$m\"" "$V2" || { echo "no finding for $m"; false; }
    done
    # The v2-only findings stay out of the screen output
    [[ "$output" != *"could not be read"* ]]
    # Per user, and the administrators
    PATH="$b:$PATH" mac --json-v2 --output="$V2" --check=accounts
    [[ "$(v2_finding 'macos.accounts.admins')" == *'"status": "error"'* ]]
    STUB_LOCK="unknown option" mac --json-v2 --output="$V2" --check=screenlock
    [[ "$(v2_finding 'macos.screenlock.password')" == *'"status": "error"'*'"type": "user"'*'unknown option'* ]]
}

@test "macos v2: SSH off is not applicable, SSH on gives the Linux check IDs" {
    local d="$BATS_TEST_TMPDIR/ssh"
    mkdir -p "$d/sshd_config.d"
    printf 'PermitRootLogin yes\nPasswordAuthentication no\n' > "$d/sshd_config"
    export ANZEN_SSHD_DIR="$d"
    V2="$BATS_TEST_TMPDIR/r.json"
    mac --check=ssh --json-v2 --output="$V2"
    [[ "$(v2_finding 'ssh.daemon.root_login')" == *'"status": "fail"'*'"value": "yes"'* ]]
    [[ "$(v2_finding 'ssh.daemon.password_authentication')" == *'"status": "pass"'* ]]
    # No main file: the default is not known, so no pass
    rm "$d/sshd_config"
    mac --check=ssh --json-v2 --output="$V2"
    [[ "$(v2_finding 'ssh.daemon.root_login')" == *'"status": "error"'*"not readable: $d/sshd_config"* ]]
    mkdir -p "$BATS_TEST_TMPDIR/off"
    printf '#!/bin/sh\necho "Active Internet connections"\n' > "$BATS_TEST_TMPDIR/off/netstat"
    chmod +x "$BATS_TEST_TMPDIR/off/netstat"
    PATH="$BATS_TEST_TMPDIR/off:$PATH" mac --check=ssh --json-v2 --output="$V2"
    [[ "$(v2_finding 'macos.ssh.remote_login')" == *'"status": "not_applicable"'* ]]
}

@test "macos v2: names from the system are quoted in commands" {
    local t="$BATS_TEST_TMPDIR" d="$BATS_TEST_TMPDIR/Users/a/Library/LaunchAgents" p
    mkdir -p "$d"
    p="$t/unsigned\$(touch pwned)\"; touch pwned2; \""
    printf '#!/bin/sh\n' > "$p"
    printf 'Program=%s\n' "$p" > "$d/x;touch pwned3.plist"
    V2="$t/r.json"
    ANZEN_LAUNCHD_DIRS="$d" ANZEN_USERS_DIR="$t/Users" mac --check=launchd --json-v2 --output="$V2"
    v2_valid "$V2"
    local line; line=$(v2_finding 'macos.launchd.unsigned')
    [[ "$line" == *'"type": "file"'* ]]
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import json,sys; print([f for f in json.load(open(sys.argv[1]))["findings"] if f["check_id"] == "macos.launchd.unsigned"][0]["remediation_steps"][0]["command"])' "$V2" > "$t/cmd.sh"
        printf '#!/bin/sh\nprintf "%%s\\n" "$2" >> args\n' > "$t/codesign"; cp "$t/codesign" "$t/launchctl"; chmod +x "$t/codesign" "$t/launchctl"
        (cd "$t" && PATH="$t:$PATH" bash cmd.sh)
        [ ! -e "$t/pwned" ] && [ ! -e "$t/pwned2" ] && [ ! -e "$t/pwned3" ]
        [ "$(cat "$t/args")" = "$p
system/x;touch pwned3" ]
    else
        [[ "$line" == *'unsigned\\$\\(touch\\ pwned'* ]]
    fi
}

@test "macos v2: what a normal user cannot read is not a pass" {
    [ "$(id -u)" -ne 0 ] || skip "root reads everything"
    local t="$BATS_TEST_TMPDIR"
    mkdir -p "$t/Users/a/Library" "$t/Users/b/p"
    chmod 000 "$t/Users/a/Library" "$t/Users/b/p"
    V2="$t/r.json"
    ANZEN_LAUNCHD_DIRS="$t/none" ANZEN_USERS_DIR="$t/Users" ANZEN_IOC_SCAN_DIRS="$t/Users" mac --check=launchd --check=compromise --json-v2 --output="$V2"
    chmod 755 "$t/Users/a/Library" "$t/Users/b/p"
    [[ "$(v2_finding 'macos.launchd.writable')" == *'"status": "error"'*"$t/Users/a"* ]]
    [[ "$(v2_finding 'compromise.malware.indicator')" == *'"status": "error"'*'Full Disk Access'* ]]
}

@test "macos v2: an accepted risk is accepted, --json-v2 alone writes one file" {
    local id
    id=$(bash -c "source '$ANZEN_DIR/lib/output.sh' 2>/dev/null; _finding_id 'Gatekeeper' 'Gatekeeper disabled — unsigned apps run without checks'")
    printf '%s 2999-01-01 lab machine\n' "$id" > "$BATS_TEST_TMPDIR/accept"
    V2="$BATS_TEST_TMPDIR/one/r.json"
    mac --check=gatekeeper --accept="$BATS_TEST_TMPDIR/accept" --json-v2 --output="$V2"
    [ "$status" -eq 0 ]
    [[ "$(v2_finding macos.gatekeeper.enabled)" == *"\"id\": \"$id\""*'"status": "accepted", "severity": "high"'* ]]
    [ "$(ls "$BATS_TEST_TMPDIR/one")" = r.json ]
    # No temporary files stay behind
    mkdir "$BATS_TEST_TMPDIR/tmp"
    TMPDIR="$BATS_TEST_TMPDIR/tmp" mac --check=gatekeeper --json-v2 --output="$V2"
    [ -z "$(ls -A "$BATS_TEST_TMPDIR/tmp")" ]
}

@test "macos v2: the macOS lines of checks.tsv fit the messages of the script" {
    # The messages as findings lines, each $value as "1". The disk lines (built
    # with echo) are left out
    awk '
        /^_ts_report\(/ { section = "Trust Stores"; next }
        /^check_[a-z]*\(/ { section = "" }
        /^[[:space:]]*(#|local )/ { next }
        match($0, /^ *section "[^"]*"/) { split($0, q, "\""); section = q[2]; next }
        section != "" { line = $0; gsub(/[$]key/, /security responses/ ? "ConfigDataInstall" : "AutomaticDownload", line); gsub(/[$][(]basename "[$]kc"[)]/, "1", line)
            while (match(line, /(^|[^A-Za-z0-9_$-])(ok|warn|fail|info|v2_error) "[^"]*/)) {
                m = substr(line, RSTART, RLENGTH); level = m ~ /info "/ ? "INFO" : "WARN"; line = substr(line, RSTART + RLENGTH)
                sub(/^[^"]*"/, "", m); gsub(/[$][{(][^})]*[})]|[$][A-Za-z0-9_]+/, "1", m)
                if (m != "1") print level "\t" section "\t" m "\tid\t" } }' "$ANZEN_DIR/macos/anzen-macos.sh" > "$BATS_TEST_TMPDIR/msgs"
    [ "$(wc -l < "$BATS_TEST_TMPDIR/msgs")" -gt 50 ]
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/controls.sh"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/msgs" _findings_map "$ANZEN_DIR/lib/data/checks.tsv" 6 | paste - "$BATS_TEST_TMPDIR/msgs" > "$BATS_TEST_TMPDIR/mapped"
    run awk -F'\t' '$1 == "" && !/\tINFO\t/' "$BATS_TEST_TMPDIR/mapped"
    echo "$output"
    [ -z "$output" ]
    # And every line of the macOS block is the first match of a message
    awk -F'\t' -v OFS='\t' '!/^[[:space:]]*(#|$)/ { $3 = NR; print }' "$ANZEN_DIR/lib/data/checks.tsv" > "$BATS_TEST_TMPDIR/numbered"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/msgs" _findings_map "$BATS_TEST_TMPDIR/numbered" 6 > "$BATS_TEST_TMPDIR/hits"
    run awk -F'\t' 'NR == FNR { hit[$1] = 1; next }
        /^# ── / { mac = /macOS edition/ }
        mac && !/^#/ { n++; if (!(FNR in hit)) print "never matched: " $1 " / " $2 }
        END { if (!n) print "no macOS block" }' "$BATS_TEST_TMPDIR/hits" "$ANZEN_DIR/lib/data/checks.tsv"
    echo "$output"
    [ -z "$output" ]
}

@test "macos: a drop-in file decides PermitRootLogin, as it does for sshd" {
    local d="$BATS_TEST_TMPDIR/ssh-dropin"
    mkdir -p "$d/sshd_config.d"
    echo 'PermitRootLogin yes' > "$d/sshd_config"
    echo 'PermitRootLogin no' > "$d/sshd_config.d/10-a.conf"
    export ANZEN_SSHD_DIR="$d"
    V2="$BATS_TEST_TMPDIR/dropin.json"
    mac --check=ssh --json-v2 --output="$V2"
    [[ "$(v2_finding 'ssh.daemon.root_login')" == *'"status": "pass"'* ]]
}

@test "macos: SIP with parts switched off is not enabled" {
    STUB_SIP="enabled (Custom Configuration)" mac --check=sip
    [[ "$output" == *"[WARN] System Integrity Protection in a custom/partial configuration"* ]]
    [[ "$output" != *"[ OK ]"* ]]
}

@test "macos: FileVault that is still encrypting is not on yet" {
    STUB_FILEVAULT="On.
Encryption in progress: Percent completed = 12" mac --check=filevault
    [[ "$output" == *"[INFO] FileVault encryption in progress"* ]]
    [[ "$output" != *"[ OK ]"* ]]
}

@test "macos: the Gatekeeper fix is spctl only before macOS 15" {
    local b="$BATS_TEST_TMPDIR/os14"
    mkdir -p "$b"; printf '#!/bin/sh\necho 14.7\n' > "$b/sw_vers"; chmod +x "$b/sw_vers"
    PATH="$b:$PATH" mac --check=gatekeeper --json --output="$BATS_TEST_TMPDIR/g.json"
    grep -qF '"remedy": "sudo spctl --master-enable"' "$BATS_TEST_TMPDIR/g.json"
    mac --check=gatekeeper --json --output="$BATS_TEST_TMPDIR/g.json"
    ! grep -q spctl "$BATS_TEST_TMPDIR/g.json" || false
}

@test "macos: read-only volumes are full by design and not reported" {
    local b="$BATS_TEST_TMPDIR/ro"
    mkdir -p "$b"
    cat > "$b/df" <<'S'
#!/bin/sh
echo 'Filesystem 1024-blocks Used Available Capacity  Mounted on'
echo '/dev/disk3s5   971350180 66000000 819000000     8%    /System/Volumes/Data'
echo '/dev/disk7s1    17000000 16500000    500000    98%    /Library/Developer/CoreSimulator/Volumes/iOS_21A328'
echo '/dev/disk8s1      200000   200000         0   100%    /Volumes/Some App'
echo '/dev/disk9s1      200000   190000     10000    95%    /Volumes/Backup'
S
    cat > "$b/mount" <<'S'
#!/bin/sh
echo '/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect, root data)'
echo '/dev/disk7s1 on /Library/Developer/CoreSimulator/Volumes/iOS_21A328 (apfs, local, nodev, nosuid, read-only, noowners, noatime, nobrowse)'
echo '/dev/disk8s1 on /Volumes/Some App (hfs, local, nodev, nosuid, read-only, noowners, quarantine)'
echo '/dev/disk9s1 on /Volumes/Backup (apfs, local, nodev, nosuid, journaled, noowners)'
S
    chmod +x "$b/df" "$b/mount"
    PATH="$b:$PATH" mac --check=system
    [[ "$output" == *"[ OK ] Disk /System/Volumes/Data: 8% used"* ]]
    [[ "$output" == *"[FAIL] Disk /Volumes/Backup: 95% used"* ]]
    [[ "$output" != *CoreSimulator* ]]
    [[ "$output" != *"/Volumes/Some"* ]]
}

@test "macos: sshd settings in a Match block or a file without .conf are read as sshd does" {
    local d="$BATS_TEST_TMPDIR/ssh-match"
    mkdir -p "$d/sshd_config.d"
    export ANZEN_SSHD_DIR="$d"
    # One user without passwords is not everybody
    printf 'Match User backup\n  PasswordAuthentication no\n' > "$d/sshd_config.d/10-backup.conf"
    echo 'UsePAM yes' > "$d/sshd_config"
    mac --check=ssh
    [[ "$output" == *"[WARN] SSH password authentication enabled"* ]]
    # Apple's sshd_config has "Include /etc/ssh/sshd_config.d/*"
    echo 'PermitRootLogin = "yes"' > "$d/sshd_config.d/20-local"
    mac --check=ssh
    [[ "$output" == *"[FAIL] PermitRootLogin yes"* ]]
}

@test "macos: SSH still takes passwords through keyboard-interactive and PAM" {
    local d="$BATS_TEST_TMPDIR/ssh-kbd"
    mkdir -p "$d/sshd_config.d"
    export ANZEN_SSHD_DIR="$d"
    echo '# empty' > "$d/sshd_config"
    echo 'UsePAM yes' > "$d/sshd_config.d/100-macos.conf"
    echo 'PasswordAuthentication no' > "$d/sshd_config.d/100-anzen.conf"
    V2="$BATS_TEST_TMPDIR/kbd.json"
    mac --check=ssh --json-v2 --output="$V2"
    [[ "$output" == *"[WARN] SSH password authentication enabled"* ]]
    [[ "$(v2_finding 'ssh.daemon.password_authentication')" == *'KbdInteractiveAuthentication yes (default), UsePAM yes'* ]]
    echo 'KbdInteractiveAuthentication no' >> "$d/sshd_config.d/100-anzen.conf"
    mac --check=ssh
    [[ "$output" == *"[ OK ] SSH password authentication disabled"* ]]
}

@test "macos: update settings of a management profile win over the local ones" {
    local b="$BATS_TEST_TMPDIR/mdm"
    mkdir -p "$b"
    printf '#!/bin/sh\ncase "$2:$3" in\n"/Library/Managed Preferences/com.apple.SoftwareUpdate:CriticalUpdateInstall") echo 0 ;;\n/Library/Preferences/com.apple.SoftwareUpdate:*) echo 1 ;;\n*) exit 1 ;;\nesac\n' > "$b/defaults"
    chmod +x "$b/defaults"
    PATH="$b:$PATH" mac --check=updates
    [[ "$output" == *"[FAIL] CriticalUpdateInstall disabled"* ]]
    [[ "$output" == *"[ OK ] ConfigDataInstall enabled"* ]]
}

@test "macos: a launch daemon behind a link is judged by the program, not by the link" {
    local t="$BATS_TEST_TMPDIR" d="$BATS_TEST_TMPDIR/LaunchDaemons"
    mkdir -p "$d" "$t/bin"
    printf '#!/bin/sh\n' > "$t/bin/closed"; printf '#!/bin/sh\n' > "$t/bin/open"
    chmod 755 "$t/bin/closed"; chmod 777 "$t/bin/open"
    # New links have mode 755 on macOS and 777 on Linux
    (umask 022; ln -s closed "$t/bin/link-closed"; ln -s open "$t/bin/link-open")
    echo "Program=$t/bin/link-closed" > "$d/com.example.closed.plist"
    echo "Program=$t/bin/link-open" > "$d/com.example.open.plist"
    chmod 644 "$d"/*.plist
    ANZEN_LAUNCHD_DIRS="$d" ANZEN_ROOT_UID="$(id -u)" mac --check=launchd
    [[ "$output" == *"[FAIL] Launch daemon com.example.open runs a program non-root users can change: $t/bin/link-open"* ]]
    [[ "$output" != *"com.example.closed"* ]]
}

@test "macos: a launch daemon that starts a shell script is judged by the script" {
    local t="$BATS_TEST_TMPDIR" d="$BATS_TEST_TMPDIR/LaunchDaemons"
    mkdir -p "$d" "$t/bin"
    printf '#!/bin/sh\n' > "$t/bin/bash"; printf 'x\n' > "$t/bin/loose.sh"; printf 'x\n' > "$t/bin/tight.sh"
    chmod 755 "$t/bin/bash" "$t/bin/tight.sh"; chmod 777 "$t/bin/loose.sh"
    printf 'ProgramArguments.0=%s\nProgramArguments.1=-e\nProgramArguments.2=%s\n' "$t/bin/bash" "$t/bin/loose.sh" > "$d/com.example.loose.plist"
    printf 'ProgramArguments.0=%s\nProgramArguments.1=%s\n' "$t/bin/bash" "$t/bin/tight.sh" > "$d/com.example.tight.plist"
    chmod 644 "$d"/*.plist
    ANZEN_LAUNCHD_DIRS="$d" ANZEN_ROOT_UID="$(id -u)" mac --check=launchd
    [[ "$output" == *"[FAIL] Launch daemon com.example.loose runs a program non-root users can change: $t/bin/loose.sh"* ]]
    [[ "$output" != *"com.example.tight"* ]]
}

@test "macos: the last accepted risk counts without a newline after it" {
    mac --check=filevault --json --output="$BATS_TEST_TMPDIR/a.json"
    printf '%s 2999-01-01 test Mac' "$(grep -oE 'filevault-[0-9a-f]{8}' "$BATS_TEST_TMPDIR/a.json" | head -1)" > "$BATS_TEST_TMPDIR/accept"
    mac --check=filevault --accept="$BATS_TEST_TMPDIR/accept"
    [ "$status" -eq 0 ]
    [[ "$output" == *"[accepted until 2999-01-01: test Mac]"* ]]
}
