#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
#
# Anzen (安全) for macOS — security audit with the same report format as anzen.sh.
#
# Runs with the Bash 3.2 that ships with macOS (no Homebrew needed). Reports use
# the same finding IDs, accept-file format, JSON layout and history layout as
# the Linux and Windows editions, so one anzen dashboard covers all three.
#
#   sudo ./macos/anzen-macos.sh            # audit this Mac
#   sudo ./macos/anzen-macos.sh --json     # + reports/anzen_<timestamp>.json
#   ./macos/anzen-macos.sh --help
#
# Root gives complete results (sharing services, admin settings); without it the
# script still runs and says which checks were limited.

set -u

ANZEN_VERSION="0.34.0"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
FAIL_PENALTY=10
WARN_PENALTY=3
SOCKETFILTERFW="${ANZEN_SOCKETFILTERFW:-/usr/libexec/ApplicationFirewall/socketfilterfw}"
# Overridable for tests
SYSTEM_ROOTS_KEYCHAIN="${ANZEN_SYSTEM_ROOTS_KEYCHAIN:-/System/Library/Keychains/SystemRootCertificates.keychain}"
SYSTEM_KEYCHAIN="${ANZEN_SYSTEM_KEYCHAIN:-/Library/Keychains/System.keychain}"
CERT_PEM="${ANZEN_CERT_PEM:-/etc/ssl/cert.pem}"
HOMEBREW_BUNDLES="${ANZEN_HOMEBREW_BUNDLES-/opt/homebrew/etc/ca-certificates/cert.pem /usr/local/etc/ca-certificates/cert.pem /opt/homebrew/etc/openssl@3/cert.pem /usr/local/etc/openssl@3/cert.pem}"
CHECK_RUNTIMES="${ANZEN_CHECK_RUNTIMES:-1}"   # Python certifi, Java cacerts
XPROTECT_DIR="${ANZEN_XPROTECT_DIR:-/Library/Apple/System/Library/CoreServices}"
# Unquoted on use: the /Users/* glob expands to every user's agents
LAUNCHD_DIRS="${ANZEN_LAUNCHD_DIRS:-/Library/LaunchDaemons /Library/LaunchAgents /Users/*/Library/LaunchAgents}"
USERS_DIR="${ANZEN_USERS_DIR:-/Users}"
SSHD_DIR="${ANZEN_SSHD_DIR:-/etc/ssh}"
ROOT_UID="${ANZEN_ROOT_UID:-0}"   # tests run as a normal user
# Project folders searched for supply-chain worm loader files (lib/data/ioc.tsv)
IOC_SCAN_DIRS="${ANZEN_IOC_SCAN_DIRS:-/Users}"
IOC_FILE="${ANZEN_IOC_FILE:-$ROOT_DIR/lib/data/ioc.tsv}"

MODULES="system inventory updates xprotect filevault sip gatekeeper firewall sharing accounts screenlock ssh launchd extensions profiles truststore compromise"

usage() {
    cat <<EOF
Anzen $ANZEN_VERSION — macOS Security Audit

Usage: $0 [options]

  --check=MODULE     Run only this module (repeatable). Modules:
                     $MODULES
  --json             Write a JSON report (reports/anzen_<timestamp>.json, or --output)
  --json-v2          Write a JSON report with severity, evidence and ISO 27001 / NIS2
                     references per finding (reports/anzen-v2_<timestamp>.json)
  --html             Write an HTML report
  --txt              Write a plain-text report
  --sarif            Write a SARIF 2.1.0 report (GitHub/GitLab code scanning)
  --csv              Write a CSV of the findings, with NIST / CIS control references
  --output=FILE      Report path; with several formats the extension is swapped
                     per format (out.json, out.html, ...). Alone it means --json
  --history=DIR      Save the run as DIR/<host>/<UTC timestamp>.json (anzen history layout)
  --accept=FILE      Accepted risks: "ID YYYY-MM-DD reason" per line (default: anzen.accept)
  --quiet, -q        Hide INFO lines and section banners
  --no-color         Plain output (NO_COLOR is honoured too)
  --strict           Exit 1 on WARN as well as FAIL
  --list             List modules
  --version, -v      Print version
  --help, -h         This help
EOF
}

# ── Arguments ────────────────────────────────────────────────────────────────
CHECKS=""; JSON=false; JSON_V2=false; HTML=false; TXT=false; SARIF=false; CSV=false; OUTPUT=""; HISTORY=""; ACCEPT_FILE="$ROOT_DIR/anzen.accept"
QUIET=false; STRICT=false; COLOR=true
[ -n "${NO_COLOR:-}" ] && COLOR=false
for arg in "$@"; do
    case $arg in
        --check=*)   CHECKS="$CHECKS ${arg#*=}" ;;
        --json)      JSON=true ;;
        --json-v2)   JSON_V2=true ;;
        --html)      HTML=true ;;
        --txt)       TXT=true ;;
        --sarif)     SARIF=true ;;
        --csv)       CSV=true ;;
        --output=*)  OUTPUT="${arg#*=}" ;;
        --history=*) HISTORY="${arg#*=}" ;;
        --accept=*)  ACCEPT_FILE="${arg#*=}" ;;
        --quiet|-q)  QUIET=true ;;
        --no-color)  COLOR=false ;;
        --strict)    STRICT=true ;;
        --list)      for m in $MODULES; do echo "$m"; done; exit 0 ;;
        --version|-v) echo "anzen-macos $ANZEN_VERSION"; exit 0 ;;
        --help|-h)   usage; exit 0 ;;
        *)           echo "Unknown option: $arg  (try --help)" >&2; exit 1 ;;
    esac
done
if [ -n "$OUTPUT" ] && ! $HTML && ! $TXT && ! $SARIF && ! $CSV && ! $JSON_V2; then JSON=true; fi
for c in $CHECKS; do
    case " $MODULES " in *" $c "*) ;; *) echo "Unknown module: $c  (valid: $MODULES)" >&2; exit 1 ;; esac
done

if $COLOR; then
    RED=$'\033[0;31m'; YELLOW=$'\033[1;33m'; GREEN=$'\033[0;32m'; CYAN=$'\033[0;36m'; BOLD=$'\033[1m'; NC=$'\033[0m'
else
    RED=''; YELLOW=''; GREEN=''; CYAN=''; BOLD=''; NC=''
fi

FINDINGS=$(mktemp "${TMPDIR:-/tmp}/anzen-macos.XXXXXX")
V2_DIR=$(mktemp -d "${TMPDIR:-/tmp}/anzen-macos.XXXXXX")   # owner only: findings and details for --json-v2
trap 'rm -f "$FINDINGS" "$FINDINGS.tmp" "$FINDINGS.ioc"; rm -rf "$V2_DIR"' EXIT
SECTION="General"

# ── Finding IDs (same scheme as lib/output.sh _finding_id) ───────────────────
# Section slug + first 8 hex of the MD5 of the lower-cased message with
# volatile numbers normalised. GNU sed spells the word boundary \b; macOS
# (BSD) sed has [[:<:]] and [[:>:]] instead.
if sed --version >/dev/null 2>&1; then _WB_END='\b'; _WB_START='\b'; else _WB_END='[[:>:]]'; _WB_START='[[:<:]]'; fi

_md5() { if command -v md5sum >/dev/null 2>&1; then md5sum | cut -c1-8; else md5 -q | cut -c1-8; fi; }

_finding_id() {
    local slug norm
    slug=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-')
    slug="${slug#-}"; slug="${slug%-}"
    norm=$(printf '%s' "$2" | tr '[:upper:]\t\n' '[:lower:]  ' | sed -E \
        -e "s/[0-9]+(\\.[0-9]+)? ?(%|[kmgtp]i?b?${_WB_END}|days?${_WB_END}|hours?${_WB_END}|minutes?${_WB_END}|seconds?${_WB_END}|ms${_WB_END})/#\\2/g" \
        -e 's/\(([0-9]+)( [a-z]+)*\)/(#)/g' \
        -e "s/${_WB_START}[0-9]+ (found|files?|entries|items|packages?|updates?|failed|attempts?|services?|containers?|users?|accounts?|rules?|processes|connections?)${_WB_END}/# \\1/g" \
        -e 's/[[:space:]]+/ /g')
    printf '%s-%s' "$slug" "$(printf '%s' "$norm" | _md5)"
}

# Tests source the script for its functions only (tests/macos/check-ids.sh)
if [ "${ANZEN_SOURCE_ONLY:-}" = 1 ]; then return 0 2>/dev/null || exit 0; fi

# ── Accepted risks ───────────────────────────────────────────────────────────
ACCEPTED=""   # "ID<TAB>UNTIL<TAB>REASON" lines
if [ -f "$ACCEPT_FILE" ]; then
    while read -r id until reason || [ -n "$id" ]; do   # last line without a newline
        case $id in ''|\#*) continue ;; esac
        case $until in
            [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ACCEPTED="$ACCEPTED$id	$until	${reason:-no reason given}
" ;;
            *) echo "[WARN] $ACCEPT_FILE: '$id' needs an expiry date (YYYY-MM-DD) — ignored" >&2 ;;
        esac
    done < "$ACCEPT_FILE"
fi

# ── Output ───────────────────────────────────────────────────────────────────
section() {
    SECTION=$1
    $QUIET && return 0
    printf '\n%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n%s  %s%s\n%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' \
        "$BOLD$CYAN" "$NC" "$BOLD$CYAN" "$1" "$NC" "$BOLD$CYAN" "$NC"
}

# f_check, f_resource, f_evidence, f_status: details of the next finding for --json-v2
# shellcheck source=../lib/finding.sh
. "$ROOT_DIR/lib/finding.sh"
V2_REMEDY=""   # set before a finding: its remedy in the v2 report, when that must differ

_q() { printf '%q' "$1"; }

# _add_v2 LEVEL MESSAGE ID REMEDY [accepted] — the finding for the v2 report. It has
# its own file, so the v1 reports stay as they are
_add_v2() {
    local remedy=${V2_REMEDY:-$4}
    V2_REMEDY=""
    if ! $JSON_V2; then _f_clear; return 0; fi
    # Many remedies are advice for a person: only these are commands
    case $remedy in
        ''|\#*) ;;
        *", then "*) remedy="# $remedy" ;;
        "sudo "*|"echo "*|"lsof "*|"codesign "*|"brew "*|"pip3 "*) ;;
        *) remedy="# $remedy" ;;
    esac
    printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$SECTION" "$2" "$3" "$(printf '%s' "$remedy" | tr '\t\n' '  ')" >> "$V2_DIR/findings"
    FINDINGS_FILE="$V2_DIR/findings" _f_record "$1" "${5:-}"
}

# v2_error MESSAGE — a check that could not run and has no line in the v1 reports
v2_error() {
    $JSON_V2 || return 0
    f_status error
    _add_v2 INFO "$1" "$(_finding_id "$SECTION" "$1")" ""
}

# _add LEVEL MESSAGE [REMEDY]
_add() {
    local level=$1 msg remedy=${3:-} id note="" acc until reason accepted=""
    msg=$(printf '%s' "$2" | tr '\t\n' '  ')
    id=$(_finding_id "$SECTION" "$msg")
    if [ "$level" = FAIL ] || [ "$level" = WARN ]; then
        acc=$(printf '%s' "$ACCEPTED" | awk -F'\t' -v id="$id" '$1 == id { print $2 "\t" $3; exit }')
        if [ -n "$acc" ]; then
            until=${acc%%	*}; reason=${acc#*	}
            if [ "$until" \> "$(date +%Y-%m-%d)" ] || [ "$until" = "$(date +%Y-%m-%d)" ]; then
                level=INFO; accepted=accepted; note=" [accepted until $until: $reason]"
            else
                note=" [acceptance expired $until: $reason]"
            fi
        fi
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$level" "$SECTION" "$msg$note" "$id" "$(printf '%s' "$remedy" | tr '\t\n' '  ')" >> "$FINDINGS"
    _add_v2 "$level" "$msg$note" "$id" "$remedy" "$accepted"
    case $level in
        FAIL) printf '%s[FAIL]%s %s\n' "$RED" "$NC" "$msg$note" ;;
        WARN) printf '%s[WARN]%s %s\n' "$YELLOW" "$NC" "$msg$note" ;;
        OK)   printf '%s[ OK ]%s %s\n' "$GREEN" "$NC" "$msg$note" ;;
        INFO) $QUIET || printf '%s[INFO]%s %s\n' "$CYAN" "$NC" "$msg$note" ;;
    esac
}
ok()   { _add OK "$1"; }
info() { _add INFO "$1"; }
warn() { _add WARN "$1" "${2:-}"; }
fail() { _add FAIL "$1" "${2:-}"; }

IS_ROOT=false; [ "$(id -u)" -eq 0 ] && IS_ROOT=true
_defaults() { defaults read "$1" "$2" 2>/dev/null; }

# ── Checks ───────────────────────────────────────────────────────────────────

# Supply-chain indicators from lib/data/ioc.tsv (shared with the Linux edition):
# established connections to known malware servers, and the setup.mjs loader the
# ChainDrop npm worm plants next to .claude/settings.json and .vscode/tasks.json
_file_sha256() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1; else sha256sum "$1" 2>/dev/null | cut -d' ' -f1; fi; }

check_compromise() {
    section "Indicators of Compromise"
    if [ ! -f "$IOC_FILE" ]; then f_status error; info "Indicator list not found"; return 0; fi
    local hits=0 unread="" sockets peers type value incident name ref f sum cfg d roots=""
    info "Indicator list: $(grep -vcE '^[[:space:]]*(#|$)' "$IOC_FILE") entries"

    # netstat prints the peer as address.port (IPv4 and IPv6)
    sockets=$(netstat -an -p tcp 2>/dev/null)
    [ -n "$sockets" ] || unread="netstat gave no output"
    peers=$(printf '%s\n' "$sockets" | awk '$NF == "ESTABLISHED" { sub(/\.[0-9]+$/, "", $5); print $5 }' | sort -u)
    while IFS='	' read -r type value incident name ref; do
        [ "$type" = "ip" ] || continue
        printf '%s\n' "$peers" | grep -qxF "$value" || continue
        f_resource address "$value"
        fail "Connection to a known malware server: $value ($incident, $name)" "lsof -nP -iTCP@$value  # find the process, disconnect the Mac, rotate every credential it could read"
        hits=$((hits + 1))
    done < "$IOC_FILE"

    # shellcheck disable=SC2086  # IOC_SCAN_DIRS is a space-separated list
    for d in $IOC_SCAN_DIRS; do [ -d "$d" ] && roots="$roots $d"; done
    if [ -n "$roots" ]; then
        # shellcheck disable=SC2086
        find $roots -maxdepth 8 \( -name node_modules -o -name .git -o -name Library \) -prune -o \
            -type f -name setup.mjs \( -path '*/.claude/*' -o -path '*/.vscode/*' \) -print 2>/dev/null > "$FINDINGS.ioc" \
            || unread="${unread:+$unread, }some folders under$roots could not be read (root and Full Disk Access needed)"
        while IFS= read -r f; do
            sum=$(_file_sha256 "$f")
            incident=$(awk -F'\t' -v h="$sum" '$1 == "sha256" && $2 == h { print $3 ", " $4; exit }' "$IOC_FILE")
            if [ -n "$incident" ]; then
                f_resource file "$f"
                f_evidence file "$f" "sha256 $sum"
                fail "Known malware file: $f ($incident)" "# do not open the project in an editor or agent; delete \"$f\" and the hook that starts it, rotate npm/GitHub/cloud credentials used on this Mac"
                hits=$((hits + 1)); continue
            fi
            cfg=""
            case $f in
                */.claude/setup.mjs) cfg="${f%/*}/settings.json" ;;
                */.vscode/setup.mjs) cfg="${f%/*}/tasks.json" ;;
            esac
            if [ -n "$cfg" ] && grep -qs 'setup\.mjs' "$cfg"; then
                f_resource file "$cfg"
                warn "Editor settings start a setup.mjs loader, as the ChainDrop worm does: $cfg" "# read \"$f\" and \"$cfg\"; if you did not write them, treat the project and its credentials as compromised"
                hits=$((hits + 1))
            fi
        done < "$FINDINGS.ioc"
        rm -f "$FINDINGS.ioc"
    else
        unread="${unread:+$unread, }no folder to search in $IOC_SCAN_DIRS"
    fi
    if [ -n "$unread" ]; then f_status error; f_evidence command "anzen --check=compromise" "$unread"; fi
    if [ "$hits" -eq 0 ]; then ok "No known malware servers or loader files (supply-chain indicators)"
    elif [ -n "$unread" ]; then v2_error "Search for malware was incomplete"; fi
    return 0
}
check_system() {
    section "System Information"
    info "macOS $(sw_vers -productVersion 2>/dev/null) (build $(sw_vers -buildVersion 2>/dev/null)) on $(uname -m)"
    local boot now days
    # "{ sec = 1730000000, usec = 123 } …" — anchor on "{ sec", ".*sec" would hit usec
    boot=$(sysctl -n kern.boottime 2>/dev/null | sed -nE 's/^[{] *sec = ([0-9]+).*/\1/p')
    now=$(date +%s)
    if [ -n "$boot" ] && [ "$boot" -gt 0 ] 2>/dev/null; then
        days=$(( (now - boot) / 86400 ))
        info "Uptime: $days days"
        [ "$days" -gt 45 ] && warn "System not restarted for $days days — installed updates may be waiting for a restart" "sudo shutdown -r now"
    else
        v2_error "Time of the last restart could not be read"
    fi
    local line pct mount
    # Since macOS 11, / is the sealed read-only system volume; user data lives on
    # /System/Volumes/Data, which is the one that fills up
    local skip_root=0; df -P -l 2>/dev/null | awk '$6 == "/System/Volumes/Data"' | grep -q . && skip_root=1
    # A read-only volume (Xcode simulator runtime, mounted .dmg) is full by design
    { mount 2>/dev/null | sed -n 's/^.* on \(\/.*\) (.*read-only.*)$/RO \1/p'; df -P -l 2>/dev/null; } \
        | awk -v sr="$skip_root" '/^RO / { ro[substr($0, 4)] = 1; next }
            /^Filesystem / { next }
            { mnt = $0; sub(/^.*% +/, "", mnt) }
            !(mnt in ro) && !(sr && $6 == "/") && $6 !~ "^/(System/Volumes/(VM|Preboot|Update|xarts|iSCPreboot|Hardware)|dev)"' \
        | while read -r line; do
              pct=$(echo "$line" | awk '{ sub(/%/, "", $5); print $5 }')
              mount=$(echo "$line" | awk '{ print $6 }')
              [ -n "$pct" ] || continue
              if [ "$pct" -ge 90 ]; then echo "FAIL|Disk $mount: $pct% used"
              elif [ "$pct" -ge 75 ]; then echo "WARN|Disk $mount: $pct% used"
              else echo "OK|Disk $mount: $pct% used"; fi
          done > "$FINDINGS.tmp"
    [ -s "$FINDINGS.tmp" ] || v2_error "Disk usage could not be read"
    while IFS='|' read -r lvl msg; do
        mount=${msg#Disk }; f_resource mount "${mount%: *}"
        case $lvl in FAIL) fail "$msg" "Storage settings → Manage, or: du -sh ~/* | sort -h" ;; WARN) warn "$msg" ;; OK) ok "$msg" ;; esac
    done < "$FINDINGS.tmp"
}

# Asset inventory (INFO only, no score)
check_inventory() {
    section "Inventory"
    local v
    v=$(sysctl -n hw.model 2>/dev/null); [ -n "$v" ] && info "Hardware: $v"
    v=$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/IOPlatformSerialNumber/ { print $4; exit }')
    [ -n "$v" ] && info "Serial number: $v"
    v=$(sysctl -n machdep.cpu.brand_string 2>/dev/null); [ -n "$v" ] && info "CPU: $v ($(sysctl -n hw.logicalcpu 2>/dev/null) threads)"
    v=$(sysctl -n hw.memsize 2>/dev/null)
    [ -n "$v" ] && [ "$v" -gt 0 ] 2>/dev/null && info "Memory: $(awk -v b="$v" 'BEGIN { printf "%.1f", b / 1073741824 }') GiB"
    local n=0 a
    for a in /Applications/*.app; do [ -d "$a" ] && n=$((n + 1)); done
    info "Applications in /Applications: $n"
    return 0
}

check_updates() {
    section "Software Update"
    local p=/Library/Preferences/com.apple.SoftwareUpdate key val src fix
    for key in AutomaticCheckEnabled AutomaticDownload CriticalUpdateInstall ConfigDataInstall; do
        # A value set by a profile (MDM) wins over the local one
        src="/Library/Managed Preferences/com.apple.SoftwareUpdate"; fix="# change $key in the management profile (MDM): it wins over the local setting"
        val=$(_defaults "$src" "$key")
        [ -n "$val" ] || { src=$p; fix="sudo defaults write $p $key -bool true"; val=$(_defaults "$p" "$key"); }
        [ -n "$val" ] && f_evidence command "defaults read $(_q "$src") $key" "$val"
        case "$key:$val" in
            *:1) ok "$key enabled" ;;
            CriticalUpdateInstall:0|ConfigDataInstall:0)
                fail "$key disabled — security responses and XProtect/Gatekeeper data are not installed" "$fix" ;;
            *:0) warn "$key disabled" "$fix" ;;
            *:)  info "$key not set (macOS default applies)" ;;
        esac
        _f_clear
    done
    local n
    n=$(_defaults "$p" LastRecommendedUpdatesAvailable)
    if [ -n "$n" ] && [ "$n" -gt 0 ] 2>/dev/null; then
        V2_REMEDY="sudo softwareupdate --install --all --restart  # restarts the Mac: save open work before"
        warn "$n recommended update(s) available" "softwareupdate --install --all --restart"
    elif [ -n "$n" ]; then
        ok "No recommended updates pending"
    else
        v2_error "Pending updates could not be read"
    fi
}

check_filevault() {
    section "FileVault"
    local s; s=$(fdesetup status 2>/dev/null)
    f_evidence command "fdesetup status" "$s"
    case $s in
        # fdesetup says "FileVault is On." from the first encrypted block
        *"Encryption in progress"*) f_status manual; info "FileVault encryption in progress" ;;
        *"FileVault is On"*)  ok "FileVault is on" ;;
        *"FileVault is Off"*)
            V2_REMEDY="sudo fdesetup enable  # asks for a password and shows the recovery key: store the key before you close the window"
            fail "FileVault is off — the disk is readable by anyone with physical access" "sudo fdesetup enable" ;;
        *"in progress"*)      f_status manual; info "FileVault encryption in progress" ;;
        *) f_status error; info "FileVault status unavailable" ;;
    esac
}

check_sip() {
    section "System Integrity Protection"
    local s; s=$(csrutil status 2>/dev/null)
    f_evidence command "csrutil status" "$s"
    case $s in
        # "enabled (Custom Configuration)" has parts switched off: look for it first
        *"Custom Configuration"*|*"unknown"*) warn "System Integrity Protection in a custom/partial configuration" "Boot into Recovery, then: csrutil enable" ;;
        *"status: enabled"*)  ok "System Integrity Protection enabled" ;;
        *"status: disabled"*) fail "System Integrity Protection disabled" "Boot into Recovery, then: csrutil enable" ;;
        *) f_status error; info "SIP status unavailable" ;;
    esac
}

check_gatekeeper() {
    section "Gatekeeper"
    local s; s=$(spctl --status 2>/dev/null)
    f_evidence command "spctl --status" "$s"
    case $s in
        *"assessments enabled"*)  ok "Gatekeeper enabled" ;;
        *"assessments disabled"*)
            # spctl(8): from macOS 15 it no longer changes the global state
            local fix="sudo spctl --master-enable"
            [ "$(sw_vers -productVersion 2>/dev/null | cut -d. -f1)" -ge 15 ] 2>/dev/null \
                && fix="System Settings → Privacy & Security → Allow applications from: App Store & Known Developers"
            fail "Gatekeeper disabled — unsigned apps run without checks" "$fix" ;;
        *) f_status error; info "Gatekeeper status unavailable" ;;
    esac
}

check_firewall() {
    section "Application Firewall"
    if [ ! -x "$SOCKETFILTERFW" ]; then f_status error; info "socketfilterfw not found"; return 0; fi
    local s; s=$("$SOCKETFILTERFW" --getglobalstate 2>/dev/null)
    f_evidence command "socketfilterfw --getglobalstate" "$s"
    case $s in
        *"enabled"*|*"State = 1"*|*"State = 2"*) ok "Application firewall enabled" ;;
        *"disabled"*|*"State = 0"*) warn "Application firewall disabled" "sudo $SOCKETFILTERFW --setglobalstate on" ;;
        *) f_status error; info "Firewall state unavailable" ;;
    esac
    s=$("$SOCKETFILTERFW" --getstealthmode 2>/dev/null)
    f_evidence command "socketfilterfw --getstealthmode" "$s"
    case $s in
        *"enabled"*|*"is on"*) ok "Stealth mode enabled" ;;
        *"disabled"*|*"is off"*) warn "Stealth mode disabled (Mac answers pings and port probes)" "sudo $SOCKETFILTERFW --setstealthmode on" ;;
        *) v2_error "Stealth mode state could not be read" ;;
    esac
}

check_sharing() {
    section "Sharing Services"
    # Listening TCP ports on all interfaces, from netstat (works without root)
    local sockets ports
    sockets=$(netstat -an -p tcp 2>/dev/null)
    ports=$(printf '%s\n' "$sockets" | awk '$NF == "LISTEN" && ($4 ~ /^\*\./ || $4 ~ /^0\.0\.0\.0\./) { n = split($4, a, "."); print a[n] }' | sort -un)
    local found=false port name fix
    for spec in "22|Remote Login (SSH)|sudo systemsetup -setremotelogin off" \
                "5900|Screen Sharing / Remote Management (VNC)|System Settings → General → Sharing → Screen Sharing off" \
                "3283|Apple Remote Desktop|System Settings → General → Sharing → Remote Management off" \
                "445|File Sharing (SMB)|System Settings → General → Sharing → File Sharing off" \
                "548|File Sharing (AFP)|System Settings → General → Sharing → File Sharing off" \
                "3389|Remote Desktop (RDP)|stop the RDP server" \
                "631|Printer Sharing|System Settings → General → Sharing → Printer Sharing off"; do
        port=${spec%%|*}; name=${spec#*|}; fix=${name#*|}; name=${name%%|*}
        if printf '%s\n' "$ports" | grep -qx "$port"; then
            f_resource port "$port"
            warn "$name is listening on all interfaces (port $port)" "$fix"
            found=true
        fi
    done
    if [ -z "$sockets" ]; then f_status error; f_evidence command "netstat -an -p tcp" "no output"; fi
    $found || ok "No remote access or file sharing services listening"
    [ -n "$ports" ] && info "TCP ports listening on all interfaces: $(printf '%s' "$ports" | tr '\n' ' ')"
}

check_accounts() {
    section "Accounts"
    local p=/Library/Preferences/com.apple.loginwindow v
    v=$(_defaults "$p" autoLoginUser)
    if [ -n "$v" ]; then
        f_resource user "$v"
        fail "Automatic login enabled for '$v'" "sudo defaults delete $p autoLoginUser; sudo rm -f /etc/kcpassword"
    else
        ok "Automatic login disabled"
    fi
    [ -f /etc/kcpassword ] && f_resource file /etc/kcpassword && fail "/etc/kcpassword exists (stored auto-login password)" "sudo rm -f /etc/kcpassword"
    v=$(_defaults "$p" GuestEnabled)
    if [ "$v" = 1 ]; then warn "Guest account enabled" "sudo defaults write $p GuestEnabled -bool false"
    else ok "Guest account disabled"; fi
    local admins n
    admins=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/^GroupMembership: *//')
    if [ -n "$admins" ]; then
        n=$(printf '%s\n' $admins | grep -vc '^root$')
        info "Administrators: $admins"
        [ "$n" -gt 2 ] && f_evidence command "dscl . -read /Groups/admin GroupMembership" "$admins" && warn "$n administrator accounts — use a standard account for daily work" "System Settings → Users & Groups"
    else
        v2_error "Administrators could not be read"
    fi
    v=$(_defaults /Library/Preferences/com.apple.screensaver askForPassword)
    [ "$v" = 0 ] && warn "Password not required after screen saver / sleep (system default)" "System Settings → Lock Screen → Require password immediately"
}

# _ssh_details VALUE UNREAD — evidence for the v2 report; settings in a file that
# cannot be read are not known
_ssh_details() {
    f_resource service sshd
    f_evidence file "$SSHD_DIR/sshd_config" "${1:-not set}"
    [ -z "$2" ] || { f_status error; f_evidence file "$SSHD_DIR/sshd_config" "not readable:$2"; }
}

# _sshd_value KEYWORD — global value of a sshd keyword in lower case. sshd keeps the
# first value, and Apple's sshd_config includes sshd_config.d/* (every name) at its top.
# A line in a Match block, which ends with its file, is not for every login
_sshd_value() {
    local f v
    for f in "$SSHD_DIR"/sshd_config.d/* "$SSHD_DIR/sshd_config"; do
        [ -f "$f" ] && [ -r "$f" ] || continue
        v=$(awk -v key="$1" '{ gsub(/["\r]/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]*=[ \t]*/, " ") }
            tolower($1) == "match" { m = tolower($2) != "all"; next }
            !m && tolower($1) == key { print tolower($2); exit }' "$f")
        [ -z "$v" ] || { printf '%s\n' "$v"; return 0; }
    done
}

check_ssh() {
    section "SSH Configuration"
    local cfg="$SSHD_DIR/sshd_config" v f kbd sockets unread=""
    sockets=$(netstat -an -p tcp 2>/dev/null)
    if ! printf '%s\n' "$sockets" | awk '$NF == "LISTEN"' | grep -qE '[.:]22 '; then
        if [ -n "$sockets" ]; then f_status not_applicable; else f_status error; fi
        info "Remote Login (SSH) not listening — skipping"
        return 0
    fi
    for f in "$cfg" "$SSHD_DIR"/sshd_config.d/*; do
        case $f in *'/*') continue ;; esac   # no file there
        [ -r "$f" ] || unread="$unread $f"
    done
    v=$(_sshd_value permitrootlogin)
    _ssh_details "$v" "$unread"
    case $v in
        yes) fail "PermitRootLogin yes — direct root login allowed" "echo 'PermitRootLogin no' | sudo tee -a /etc/ssh/sshd_config.d/100-anzen.conf" ;;
        *) ok "Root login over SSH not allowed (${v:-default})" ;;
    esac
    v=$(_sshd_value passwordauthentication)
    # With PAM (Apple's 100-macos.conf) keyboard-interactive asks for the same password
    if [ "$v" = no ] && [ "$(_sshd_value usepam)" = yes ]; then
        kbd=$(_sshd_value kbdinteractiveauthentication)
        [ -n "$kbd" ] || kbd=$(_sshd_value challengeresponseauthentication)   # its old name
        [ "$kbd" = no ] || v="PasswordAuthentication no, KbdInteractiveAuthentication ${kbd:-yes (default)}, UsePAM yes"
    fi
    _ssh_details "$v" "$unread"
    case $v in
        no) ok "SSH password authentication disabled" ;;
        *)  warn "SSH password authentication enabled — prefer keys" "echo 'PasswordAuthentication no' | sudo tee -a /etc/ssh/sshd_config.d/100-anzen.conf; echo 'KbdInteractiveAuthentication no' | sudo tee -a /etc/ssh/sshd_config.d/100-anzen.conf  # first check that you can log in with a key" ;;
    esac
}

# _mtime FILE — modification time in epoch seconds (GNU stat for the tests, BSD on macOS)
_mtime() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null; }
# _owner_mode FILE — "UID MODE" (octal permission bits) of the file, not of a link to it
_owner_mode() { stat -L -c '%u %a' "$1" 2>/dev/null || stat -L -f '%u %Lp' "$1" 2>/dev/null; }
# _unsafe_perms FILE — true if FILE is not root-owned or group/other can write it
_unsafe_perms() {
    local om uid mode
    om=$(_owner_mode "$1") || return 1
    uid=${om%% *}; mode=${om##* }
    [ "$uid" != "$ROOT_UID" ] && return 0
    [ $(( 0$mode & 022 )) -ne 0 ]
}

check_xprotect() {
    section "XProtect"
    local f m newest=0 ver days
    for f in "$XPROTECT_DIR/XProtect.bundle/Contents/Info.plist" "$XPROTECT_DIR/XProtect.app/Contents/Info.plist"; do
        [ -f "$f" ] || continue
        m=$(_mtime "$f")
        [ -n "$m" ] && [ "$m" -gt "$newest" ] && newest=$m
    done
    if [ "$newest" -eq 0 ]; then f_status error; info "XProtect not found"; return 0; fi
    ver=$(_defaults "$XPROTECT_DIR/XProtect.bundle/Contents/Info" CFBundleShortVersionString)
    [ -n "$ver" ] && info "XProtect version $ver"
    days=$(( ($(date +%s) - newest) / 86400 ))
    # Apple ships XProtect data every few weeks with ConfigDataInstall on
    if [ "$days" -gt 60 ]; then
        warn "XProtect definitions last updated $days days ago" "sudo softwareupdate --background-critical"
    else
        ok "XProtect definitions last updated $days days ago"
    fi
}

# _plist_program PLIST — the program a launchd job runs (plutil "raw": macOS 12+)
_plist_program() {
    plutil -extract Program raw -o - "$1" 2>/dev/null || plutil -extract ProgramArguments.0 raw -o - "$1" 2>/dev/null
}

# _plist_script PLIST PROGRAM — the script a job gives to a shell or an interpreter:
# the first argument that is a file
_plist_script() {
    local i a
    case ${2##*/} in sh|bash|zsh|dash|ksh|csh|tcsh|env|python|python[23]*|perl|perl5*|ruby|osascript|node) ;; *) return 0 ;; esac
    for i in 1 2 3 4 5; do
        a=$(plutil -extract "ProgramArguments.$i" raw -o - "$1" 2>/dev/null) || return 0
        if [ "${a#/}" != "$a" ] && [ -f "$a" ]; then
            # "env /bin/sh script": the interpreter is an argument too
            case ${a##*/} in sh|bash|zsh|dash|ksh|csh|tcsh|python|python[23]*|perl|perl5*|ruby|osascript|node) continue ;; esac
            printf '%s\n' "$a"; return 0
        fi
    done
}

# Launch daemons run as root and launch agents as every user who logs in:
# anything a normal user can change there is a privilege escalation, and an
# unsigned program is worth a look (common malware persistence)
check_launchd() {
    section "Launch Agents & Daemons"
    local dir p f kind label prog out n=0 bad=0 unread=""
    # Without root the folders of other users are left out by the glob below
    for dir in "$USERS_DIR"/*; do
        [ -d "$dir" ] || continue
        [ -x "$dir" ] && { [ ! -d "$dir/Library" ] || [ -x "$dir/Library" ]; } || unread="$unread $dir"
    done
    # shellcheck disable=SC2086  # LAUNCHD_DIRS is a space-separated glob list
    for dir in $LAUNCHD_DIRS; do
        [ -d "$dir" ] || continue
        case $dir in */LaunchDaemons) kind="Launch daemon" ;; /Library/*) kind="Launch agent" ;; *) kind="User launch agent" ;; esac
        for p in "$dir"/*.plist; do
            [ -f "$p" ] || continue
            n=$((n + 1)); label=$(basename "$p" .plist)
            prog=$(_plist_program "$p")
            [ -n "$prog" ] || unread="$unread $p"
            if [ "$kind" != "User launch agent" ]; then
                if _unsafe_perms "$p"; then
                    f_resource file "$p"; f_evidence file "$p" "owner and mode: $(_owner_mode "$p")"
                    fail "$kind plist writable by non-root users: $p" "sudo chown root:wheel $(_q "$p") && sudo chmod 644 $(_q "$p")"
                    bad=$((bad + 1))
                fi
                for f in "$prog" "$(_plist_script "$p" "$prog")"; do
                    [ -n "$f" ] && [ -f "$f" ] && _unsafe_perms "$f" || continue
                    f_resource file "$f"; f_evidence file "$f" "owner and mode: $(_owner_mode "$f")"
                    fail "$kind $label runs a program non-root users can change: $f" "sudo chown root:wheel $(_q "$f") && sudo chmod go-w $(_q "$f")"
                    bad=$((bad + 1))
                done
            fi
            if [ -n "$prog" ] && [ -f "$prog" ] && ! out=$(codesign -v "$prog" 2>&1); then
                [ -r "$prog" ] || f_status error
                f_resource file "$prog"; f_evidence command "codesign -v" "$out"
                warn "$kind $label runs an unsigned program: $prog" "codesign -dv $(_q "$prog"); launchctl print $(_q "system/$label")  # remove the plist if you do not know it"
                bad=$((bad + 1))
            fi
        done
    done
    if [ -n "$unread" ]; then f_status error; f_evidence command "anzen --check=launchd" "could not be read:$unread"; fi
    if [ "$bad" -eq 0 ]; then ok "No unsigned or user-writable launch agents and daemons ($n files)"
    elif [ -n "$unread" ]; then v2_error "Some launch agents or daemons could not be read"; fi
    return 0
}

check_extensions() {
    section "Kernel & System Extensions"
    local loaded kexts n
    if command -v kmutil >/dev/null 2>&1; then
        # kextstat layout: the bundle ID is the field before "(version)"
        loaded=$(kmutil showloaded --list-only 2>/dev/null)
        kexts=$(printf '%s\n' "$loaded" \
            | awk 'NR > 1 { for (i = 2; i <= NF; i++) if ($i ~ /^\(/ && $(i - 1) ~ /\./) { print $(i - 1); break } }' | grep -v '^com\.apple\.' | sort -u)
        n=$(printf '%s' "$kexts" | grep -c .)
        [ -n "$loaded" ] || f_status error
        f_evidence command "kmutil showloaded --list-only" "${kexts:-$( [ -n "$loaded" ] && echo 'only com.apple.*' || echo 'no output')}"
        if [ "$n" -gt 0 ]; then
            warn "Third-party kernel extensions loaded ($n kexts)" "# kexts run in the kernel and need reduced security on Apple silicon: ask the vendor for a system extension"
            info "Kernel extensions: $(printf '%s' "$kexts" | tr '\n' ' ')"
        else
            ok "No third-party kernel extensions loaded"
        fi
    else
        f_status error; info "kmutil not available"
    fi
    if command -v systemextensionsctl >/dev/null 2>&1; then
        local ext
        ext=$(systemextensionsctl list 2>/dev/null | grep -F '[activated enabled]' | awk -F'\t' '{ print $4 }' | sed 's/ *(.*//' | sort -u)
        [ -n "$ext" ] && info "System extensions: $(printf '%s' "$ext" | tr '\n' ' ')"
    fi
    return 0
}

# Inventory only: management state and settings that are policy decisions
# Local accounts to check: every user with UID 501+ as root, otherwise yourself
_lock_users() {
    if $IS_ROOT; then dscl . -list /Users UniqueID 2>/dev/null | awk '$2 >= 501 && $1 !~ /^_/ { print $1 }'
    else id -un; fi
}
_as_user() { local u=$1; shift; if [ "$u" = "$(id -un)" ]; then "$@"; else sudo -n -H -u "$u" "$@"; fi; }

check_screenlock() {
    section "Screen Lock"
    local u st delay idle ds mi n=0 how="System Settings → Lock Screen"
    ds=$(pmset -g 2>/dev/null | awk '$1 == "displaysleep" { print $2; exit }')
    for u in $(_lock_users); do
        n=$((n + 1))
        # macOS 13+: "screenLock delay is immediate" / "... is 300 seconds" / "screenLock is off"
        st=$(_as_user "$u" sysadminctl -screenLock status 2>&1)
        f_resource user "$u"; f_evidence command "sysadminctl -screenLock status" "$st"
        case $st in
            *"screenLock is off"*)
                warn "Screen lock off for '$u' — waking the screen asks for no password" "$how → Require password after screen saver begins or display is turned off: Immediately" ;;
            *"delay is immediate"*)
                ok "Password required immediately after sleep or screen saver for '$u'" ;;
            *"delay is "*)
                delay=$(printf '%s\n' "$st" | sed -n 's/.*delay is \([0-9][0-9]*\) seconds.*/\1/p' | head -1)
                if [ -n "$delay" ] && [ "$delay" -gt 300 ]; then
                    warn "Password asked only $delay seconds after the screen saver starts for '$u'" "$how → Require password: 5 minutes or less"
                elif [ -n "$delay" ]; then ok "Password asked $delay seconds after the screen saver starts for '$u'"
                else v2_error "Screen lock state of '$u' could not be read"; fi ;;
            *) v2_error "Screen lock state of '$u' could not be read" ;;
        esac
        # Minutes until the screen saver or display sleep, whichever comes first
        idle=$(_defaults "/Library/Managed Preferences/com.apple.screensaver" idleTime)
        [ -n "$idle" ] || idle=$(_as_user "$u" defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)
        case $idle in ''|*[!0-9]*) idle=1200 ;; esac   # unset: macOS default of 20 minutes
        mi=""
        [ "$idle" -gt 0 ] && mi=$(( (idle + 59) / 60 ))
        case $ds in ''|*[!0-9]*|0) ;; *) if [ -z "$mi" ] || [ "$ds" -lt "$mi" ]; then mi=$ds; fi ;; esac
        f_resource user "$u"; f_evidence command "defaults read com.apple.screensaver, pmset -g" "idleTime $idle s, displaysleep ${ds:-unknown}"
        if [ -z "$mi" ]; then
            warn "Screen never locks by itself for '$u' (screen saver and display sleep off)" "$how → Start Screen Saver when inactive: 20 minutes or less"
        elif [ "$mi" -gt 30 ]; then
            warn "Screen locks by itself only after $mi minutes for '$u'" "$how → Start Screen Saver when inactive: 20 minutes or less"
        else
            ok "Screen saver or display sleep after $mi minutes for '$u'"
        fi
    done
    [ "$n" -gt 0 ] || { f_status error; info "No local user accounts found"; }
    return 0
}

check_profiles() {
    section "Management & Profiles"
    local s ids
    if command -v profiles >/dev/null 2>&1; then
        s=$(profiles status -type enrollment 2>/dev/null)
        case $s in
            *"MDM enrollment: Yes"*) info "Enrolled in MDM ($(printf '%s' "$s" | sed -n 's/.*MDM enrollment: //p' | head -1))" ;;
            *"MDM enrollment: No"*)  info "Not enrolled in MDM" ;;
        esac
        if $IS_ROOT; then
            ids=$(profiles list -all 2>/dev/null | sed -n 's/.*profileIdentifier: *//p' | sort -u)
            if [ -n "$ids" ]; then info "Configuration profiles: $(printf '%s' "$ids" | tr '\n' ' ')"
            else info "No configuration profiles installed"; fi
        fi
    fi
    if nvram fmm-mobileme-token-FMM >/dev/null 2>&1; then info "Find My Mac on"; else info "Find My Mac off or unknown"; fi
    [ "$(_defaults .GlobalPreferences LDMGlobalEnabled)" = 1 ] && info "Lockdown Mode on"
    return 0
}

# Distrusted CA certificates: same list and fingerprint scheme as the Linux
# truststore module (SHA-256 of the DER certificate)
_sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi; }
_sha1() { if command -v sha1sum >/dev/null 2>&1; then sha1sum; else shasum -a 1; fi; }

# _pem_certs — PEM on stdin → "FINGERPRINT<TAB>BASE64" per certificate
_pem_certs() {
    awk '/-----BEGIN CERTIFICATE-----/ { b64 = ""; on = 1; next }
         /-----END CERTIFICATE-----/   { if (on) print b64; on = 0; next }
         on { gsub(/[ \r\t]/, ""); b64 = b64 $0 }' \
    | while IFS= read -r b64; do
          printf '%s\t%s\n' "$(printf '%s' "$b64" | base64 --decode 2>/dev/null | _sha256 | awk '{ print toupper($1) }')" "$b64"
      done
}

# _ts_hits CERTS — "FINGERPRINT<TAB>BASE64" lines → matching list entries, each
# as "SEV<TAB>INCIDENT<TAB>NAME<TAB>REF<TAB>BASE64". Runs in a command
# substitution, so callers count certificates themselves (_ts_count)
TS_CHECKED=0; TS_FOUND=0
_ts_count() { [ -n "$1" ] && TS_CHECKED=$(( TS_CHECKED + $(printf '%s\n' "$1" | grep -c .) )); return 0; }
_ts_hits() {
    [ -n "$1" ] || return 0
    grep -vE '^[[:space:]]*(#|$)' "$ROOT_DIR/lib/data/distrusted-certs.tsv" \
        | awk -F'\t' 'NR == FNR { bad[$1] = $2 "\t" $3 "\t" $4 "\t" $5; next } $1 in bad { print bad[$1] "\t" $2 }' \
              - <(printf '%s\n' "$1") | sort -u
}

# _ts_report LABEL REMEDY — plain file bundles: every listed certificate counts
_ts_report() {
    local certs hits sev inc name ref _b64
    certs=$(cat)
    _ts_count "$certs"
    hits=$(_ts_hits "$certs")
    [ -n "$hits" ] || return 0
    while IFS='	' read -r sev inc name ref _b64; do
        f_resource certificate "$name"
        if [ "$sev" = WARN ]; then warn "Distrusted certificate in $1: $name [$inc]" "$2  # $ref"
        else fail "Distrusted certificate in $1: $name [$inc]" "$2  # $ref"; fi
    done <<< "$hits"
    TS_FOUND=1
}

# _ts_keychain KEYCHAIN — Apple blocks distrusted CAs in TLS trust evaluation
# while the certificate stays in SystemRootCertificates.keychain (confirmed on
# macOS 26.6.2: connections fail with -1202, yet `security verify-cert -p basic`
# still says trusted, so no local command shows the block). A match there is
# INFO; one in a keychain the user or an admin added it to is a FAIL
_ts_keychain() {
    local kc=$1 certs hits sev inc name ref b64 sha1
    certs=$(security find-certificate -a -p "$kc" 2>/dev/null | _pem_certs)
    if [ -z "$certs" ] && [ "$kc" = "$SYSTEM_ROOTS_KEYCHAIN" ]; then
        f_resource trust_store "$kc"; v2_error "$(basename "$kc") could not be read"
    fi
    _ts_count "$certs"
    hits=$(_ts_hits "$certs")
    [ -n "$hits" ] || return 0
    while IFS='	' read -r sev inc name ref b64; do
        if [ "$kc" = "$SYSTEM_ROOTS_KEYCHAIN" ]; then
            info "$name is in $(basename "$kc") — Apple blocks the compromised chain in TLS; keep macOS updated [$inc]"
        else
            sha1=$(printf '%s' "$b64" | base64 --decode 2>/dev/null | _sha1 | awk '{ print toupper($1) }')
            f_resource certificate "$name"
            fail "Distrusted certificate added to $(basename "$kc"): $name [$inc]" "sudo security delete-certificate -Z $sha1 $(_q "$kc")  # $ref"
            TS_FOUND=1
        fi
    done <<< "$hits"
}

check_truststore() {
    section "Trust Stores"
    if [ ! -f "$ROOT_DIR/lib/data/distrusted-certs.tsv" ]; then f_status error; info "Distrusted certificate list not found"; return 0; fi
    info "Distrusted certificate list: $(grep -vcE '^[[:space:]]*(#|$)' "$ROOT_DIR/lib/data/distrusted-certs.tsv") entries"
    TS_CHECKED=0; TS_FOUND=0
    local kc f
    for kc in "$SYSTEM_ROOTS_KEYCHAIN" "$SYSTEM_KEYCHAIN" \
              "$HOME/Library/Keychains/login.keychain-db"; do
        [ -f "$kc" ] && _ts_keychain "$kc"
    done

    # Command-line tools (curl, git, openssl, Homebrew's OpenSSL) read PEM
    # bundles directly and do not apply Apple's blocks
    # shellcheck disable=SC2086  # space-separated path list
    for f in "$CERT_PEM" $HOMEBREW_BUNDLES; do
        [ -f "$f" ] || continue
        case $f in
            "$CERT_PEM") _ts_report "$f (used by curl, git, openssl)" \
                "sudo cp /etc/ssl/cert.pem /etc/ssl/cert.pem.bak, then remove the listed root from /etc/ssl/cert.pem (Apple's interim guidance; a macOS update may restore it)" \
                < <(_pem_certs < "$f") ;;
            *) _ts_report "$f (Homebrew)" "brew upgrade ca-certificates openssl@3" < <(_pem_certs < "$f") ;;
        esac
    done

    [ "$CHECK_RUNTIMES" = 1 ] || { _ts_summary; return 0; }
    if command -v python3 >/dev/null 2>&1 && f=$(python3 -c 'import certifi; print(certifi.where())' 2>/dev/null) && [ -f "$f" ]; then
        _ts_report "Python certifi ($f)" "pip3 install -U certifi" < <(_pem_certs < "$f")
    fi
    if /usr/libexec/java_home >/dev/null 2>&1 && command -v keytool >/dev/null 2>&1; then
        _ts_report "Java cacerts" "update the JDK" < <(keytool -list -rfc -cacerts -storepass changeit 2>/dev/null | _pem_certs)
    fi
    _ts_summary
}

_ts_summary() {
    if [ "$TS_CHECKED" -eq 0 ]; then f_status error; info "No certificate stores found to check"
    elif [ "$TS_FOUND" -eq 0 ]; then ok "No distrusted CA certificates trusted ($TS_CHECKED certificates checked)"; fi
}

# ── Run ──────────────────────────────────────────────────────────────────────
if ! $QUIET; then
    printf '\n%s   安全  Anzen %s — macOS Security Audit%s\n' "$BOLD$CYAN" "$ANZEN_VERSION" "$NC"
    printf '%s   Host: %s  |  %s%s\n' "$CYAN" "$(hostname -s 2>/dev/null || hostname)" "$(date)" "$NC"
fi
$IS_ROOT || echo "[WARN] Not running as root — some checks will be incomplete." >&2

for m in $MODULES; do
    if [ -n "$CHECKS" ]; then case " $CHECKS " in *" $m "*) ;; *) printf 'not_selected\t%s\n' "$m" >> "$V2_DIR/findings.run"; continue ;; esac; fi
    _f_module "$m"
    "check_$m"
    printf 'run\t%s\n' "$m" >> "$V2_DIR/findings.run"
done

# ── Summary and report ───────────────────────────────────────────────────────
SECTIONS=$(awk -F'\t' -v fp="$FAIL_PENALTY" -v wp="$WARN_PENALTY" '
    $1 == "FAIL" || $1 == "WARN" || $1 == "OK" { if (!($2 in seen)) { seen[$2] = 1; o[++n] = $2 } c[$2, $1]++ }
    END { for (i = 1; i <= n; i++) { s = o[i]; sc = 100 - c[s, "FAIL"] * fp - c[s, "WARN"] * wp; if (sc < 0) sc = 0
          printf "%s\t%d\t%d\t%d\t%d\n", s, c[s, "FAIL"], c[s, "WARN"], c[s, "OK"], sc } }' "$FINDINGS")
SCORE=$(printf '%s\n' "$SECTIONS" | awk -F'\t' 'NF { t += $5; n++ } END { print (n ? int(t / n + 0.5) : 100) }')
count() { awk -F'\t' -v l="$1" '$1 == l { n++ } END { print n + 0 }' "$FINDINGS"; }
N_FAIL=$(count FAIL); N_WARN=$(count WARN); N_OK=$(count OK); N_INFO=$(count INFO)

printf '\n%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n%s  SUMMARY%s\n%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$BOLD" "$NC" "$BOLD" "$NC" "$BOLD" "$NC"
printf '%s\n' "$SECTIONS" | awk -F'\t' 'NF && ($2 || $3) { printf "  %-36s %3s%%   FAIL %-3s WARN %s\n", $1, $5, $2, $3 }'
printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$BOLD" "$NC"
printf '  %sFAIL: %s%s   %sWARN: %s%s   %sOK: %s%s   Score: %s%%\n' "$RED" "$N_FAIL" "$NC" "$YELLOW" "$N_WARN" "$NC" "$GREEN" "$N_OK" "$NC" "$SCORE"
printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$BOLD" "$NC"

# Same line layout as lib/report_json.sh — the history/dashboard parsers rely on it
json_escape() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
write_json() {
    local out=$1 host
    host=$(hostname -s 2>/dev/null || hostname)
    mkdir -p "$(dirname "$out")"
    {
        printf '{\n'
        printf '  "hostname": "%s",\n' "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]' | json_escape)"
        printf '  "os": "%s",\n' "$(printf 'macOS %s' "$(sw_vers -productVersion 2>/dev/null)" | json_escape)"
        printf '  "kernel": "%s",\n' "$(uname -r | json_escape)"
        printf '  "arch": "%s",\n' "$(uname -m)"
        printf '  "public_ip": "",\n'
        printf '  "audited_by": "%s",\n' "$(id -un | json_escape)"
        printf '  "version": "%s",\n' "$ANZEN_VERSION"
        printf '  "date": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '  "summary": {"fail": %d, "warn": %d, "ok": %d, "info": %d, "score": %d},\n' "$N_FAIL" "$N_WARN" "$N_OK" "$N_INFO" "$SCORE"
        printf '  "sections": ['
        printf '%s\n' "$SECTIONS" | awk -F'\t' 'NF { gsub(/\\/, "&&", $1); gsub(/"/, "\\\"", $1)
            printf "%s\n    {\"name\": \"%s\", \"fail\": %d, \"warn\": %d, \"ok\": %d, \"score\": %d}", (n++ ? "," : ""), $1, $2, $3, $4, $5 }'
        printf '\n  ],\n  "findings": [\n'
        awk -F'\t' 'function esc(v) { gsub(/\\/, "&&", v); gsub(/"/, "\\\"", v); gsub(/[\001-\037]/, "", v); return v }
            { if (NR > 1) printf ",\n"
              printf "    {\"id\": \"%s\", \"level\": \"%s\", \"section\": \"%s\", \"message\": \"%s\", \"remedy\": \"%s\"}", esc($4), esc($1), esc($2), esc($3), esc($5) }' "$FINDINGS"
        printf '\n  ]\n}\n'
    } > "$out"
}

# HTML, TXT and SARIF use the Linux edition's generators (kept Bash 3.2 safe),
# fed through the helpers they expect
# shellcheck disable=SC2034  # read by lib/report_*.sh
{ FINDINGS_FILE=$FINDINGS; OS_PRETTY="macOS $(sw_vers -productVersion 2>/dev/null)"; ANZEN_EDITION=macOS; }
_hostname() { hostname -s 2>/dev/null || hostname; }
_section_scores() { printf '%s\n' "$SECTIONS" | awk NF; }
_overall_score() { echo "$SCORE"; }

STAMP=$(date +%Y%m%d_%H%M%S)
N_FORMATS=0
for f in $JSON $JSON_V2 $HTML $TXT $SARIF $CSV; do $f && N_FORMATS=$((N_FORMATS + 1)); done
# Same rule as anzen.sh _report_path
_report_path() {
    local base
    if [ -z "$OUTPUT" ] && [ "$1" = v2.json ]; then echo "$ROOT_DIR/reports/anzen-v2_$STAMP.json"
    elif [ -z "$OUTPUT" ]; then echo "$ROOT_DIR/reports/anzen_$STAMP.$1"
    elif [ "$N_FORMATS" -le 1 ]; then echo "$OUTPUT"
    else
        base=$OUTPUT
        case $(basename "$base") in *.*) base=${base%.*} ;; esac
        base=${base%.sarif}
        echo "$base.$1"
    fi
}
# The shared v2 writer, with the findings and the host name of this edition. A
# subshell: the names it sets are used by the other reports too
write_json_v2() (
    # shellcheck source=../lib/remediate.sh
    . "$ROOT_DIR/lib/remediate.sh"
    _hostname() { { hostname -s 2>/dev/null || hostname; } | tr '[:upper:]' '[:lower:]'; }   # as in write_json
    # shellcheck disable=SC2034  # read by lib/report_json_v2.sh
    { ANZEN_DIR=$ROOT_DIR; OS_ID=macos; OS_VERSION=$(sw_vers -productVersion 2>/dev/null); }
    FINDINGS_FILE="$V2_DIR/findings"
    : >> "$FINDINGS_FILE"
    generate_json_v2_report "$1"
)
# _write_report LABEL EXT GENERATOR LIBFILE
_write_report() {
    local path; path=$(_report_path "$2")
    mkdir -p "$(dirname "$path")"
    # shellcheck disable=SC1090
    [ -n "$4" ] && . "$ROOT_DIR/lib/$4"
    "$3" "$path"
    printf '%s  %-10s: %s%s\n' "$BOLD$CYAN" "$1" "$path" "$NC"
}
# shellcheck source=../lib/controls.sh
. "$ROOT_DIR/lib/controls.sh"
# shellcheck source=../lib/lessons.sh
. "$ROOT_DIR/lib/lessons.sh"
$HTML  && _write_report HTML html generate_html_report report_html.sh
$TXT   && _write_report Text txt generate_txt_report report_txt.sh
$JSON  && _write_report JSON json write_json ""
$JSON_V2 && _write_report "JSON v2" v2.json write_json_v2 report_json_v2.sh
$SARIF && _write_report SARIF sarif.json generate_sarif_report report_sarif.sh
$CSV   && _write_report CSV csv generate_csv_report report_csv.sh
if [ -n "$HISTORY" ]; then
    h=$(hostname -s 2>/dev/null || hostname | cut -d. -f1)
    h=$(printf '%s' "$h" | tr '[:upper:]' '[:lower:]')
    f="$HISTORY/$h/$(date -u +%Y%m%dT%H%M%SZ).json"
    (umask 077; write_json "$f")
    printf '%s  History   : %s%s\n' "$BOLD$CYAN" "$f" "$NC"
fi

[ "$N_FAIL" -gt 0 ] && exit 1
$STRICT && [ "$N_WARN" -gt 0 ] && exit 1
exit 0
