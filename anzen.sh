#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# Anzen (安全) — Linux Security Audit Tool
# Usage: ./anzen.sh [OPTIONS]

set -uo pipefail

ANZEN_VERSION="0.34.0"
ANZEN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="$ANZEN_DIR/reports"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# ── Argument parsing ──────────────────────────────────────────────────────────
GENERATE_HTML=false
GENERATE_TXT=false
GENERATE_JSON=false
GENERATE_JSON_V2=false
GENERATE_SARIF=false
GENERATE_CSV=false
GENERATE_REMEDIATE=false
GENERATE_ANSIBLE=false
PARALLEL=false
BASELINE=false
DIFF=false
STRICT=false
OUTPUT_FILE=""
CONFIG_FILE=""
REMOTE_HOST=""
SCHEDULE=""
CHECKS=()
QUIET=false
# NO_COLOR from the environment (https://no-color.org) counts like --no-color
if [ -n "${NO_COLOR:-}" ] && [ "$NO_COLOR" != false ]; then NO_COLOR=true; else NO_COLOR=false; fi
PENTEST_TARGET=""
PENTEST_WAN=false
PENTEST_RESOLVE_IP=""
PENTEST_REMOTE_HOST=""
HISTORY_ARG=""
DASHBOARD_ONLY=""
EXPLAIN=""
DEBUG=false
OFFLINE=false
# Push agent (lib/agent.sh): enrol | list | approve | revoke | receiver | op
AGENT_MODE=""
AGENT_ARG=""

for arg in "$@"; do
    case $arg in
        --html)          GENERATE_HTML=true ;;
        --txt)           GENERATE_TXT=true ;;
        --json)          GENERATE_JSON=true ;;
        --json-v2)       GENERATE_JSON_V2=true ;;
        --sarif)         GENERATE_SARIF=true ;;
        --csv)           GENERATE_CSV=true ;;
        --remediate)     GENERATE_REMEDIATE=true ;;
        --ansible)       GENERATE_ANSIBLE=true ;;
        --parallel|-p)   PARALLEL=true ;;
        --baseline)      BASELINE=true ;;
        --diff)          DIFF=true ;;
        --strict)        STRICT=true ;;
        --quiet|-q)      QUIET=true ;;
        --no-color)      NO_COLOR=true ;;
        --debug)         DEBUG=true ;;
        --offline)       OFFLINE=true ;;
        --version|-v)    echo "anzen $ANZEN_VERSION"; exit 0 ;;
        --output=*)      OUTPUT_FILE="${arg#*=}" ;;
        --config=*)      CONFIG_FILE="${arg#*=}" ;;
        --check=*)       CHECKS+=("${arg#*=}") ;;
        --remote=*)      REMOTE_HOST="${arg#*=}" ;;
        --target=*)       PENTEST_TARGET="${arg#*=}" ;;
        --wan)            PENTEST_WAN=true ;;
        --resolve-to=*)   PENTEST_RESOLVE_IP="${arg#*=}" ;;
        --remote-pentest=*) PENTEST_REMOTE_HOST="${arg#*=}" ;;
        --schedule=*)    SCHEDULE="${arg#*=}" ;;
        --history=*)     HISTORY_ARG="${arg#*=}" ;;
        --dashboard=*)   DASHBOARD_ONLY="${arg#*=}" ;;
        --explain=*)     EXPLAIN="${arg#*=}" ;;
        --enrol=*|--enroll=*) AGENT_MODE=enrol;  AGENT_ARG="${arg#*=}" ;;
        --receiver)        AGENT_MODE=receiver ;;
        --agent-list)      AGENT_MODE=list ;;
        --agent-approve=*) AGENT_MODE=approve; AGENT_ARG="${arg#*=}" ;;
        --agent-revoke=*)  AGENT_MODE=revoke;  AGENT_ARG="${arg#*=}" ;;
        --agent-rename=*)  AGENT_MODE=rename;  AGENT_ARG="${arg#*=}" ;;
        --agent-scan=*)    AGENT_MODE=scan;    AGENT_ARG="${arg#*=}" ;;
        --agent-poll)      AGENT_MODE=poll ;;
        # Internal: lib/receiver.py calls back with the request in ANZEN_AGENT_*
        --agent-op=*)      AGENT_MODE=op;      AGENT_ARG="${arg#*=}" ;;
        --help|-h)
            cat <<EOF
Anzen $ANZEN_VERSION — Linux Security Audit Tool

Usage: $0 [OPTIONS]

Output:
  --html               HTML report (reports/anzen_TIMESTAMP.html)
  --txt                Plain text report (reports/anzen_TIMESTAMP.txt)
  --json               JSON report (reports/anzen_TIMESTAMP.json)
  --json-v2            JSON with severity, evidence and ISO 27001 / NIS2 references
                       per finding (reports/anzen-v2_TIMESTAMP.json; with --remote
                       one file per host)
  --sarif              SARIF 2.1.0 report for GitHub/GitLab code scanning
  --csv                CSV of the findings, with NIST / CIS control references
  --remediate          Generate remediate.sh from current findings
  --ansible            Same fixes as an Ansible playbook
  --output=FILE        Override output path; with several formats, the extension
                       is replaced per format (out.html, out.txt, out.json, ...)

Filtering:
  --check=MODULE       Run only specific module(s) — repeatable
  --quiet, -q          Suppress INFO lines (show FAIL/WARN/OK only)
  --no-color           Disable ANSI colour output
  --strict             Exit non-zero on WARN in addition to FAIL
  --offline            No network connections: no public-IP lookup, KEV download,
                       registry checks, trivy DB update or notifications
  --debug              Trace every command to reports/anzen_debug_TIMESTAMP.log
                       (mode 600; may contain secrets the checks matched)

Modules:
  system users ssh network network2 packages files secrets
  systemd_hardening tls compiler path_check modules
  services docker_security images logins kernel auditd cve truststore
  drift                What changed since the last run (keys, cron, units, ports…)
  compromise           Indicators of compromise (preload, temp-dir processes, miners)
  pentest              Active local self-pentest (ports, banners, HTTP)
  pentest_external     Active external endpoint pentest (requires --target)

Baseline & Diff:
  --baseline           Save current run as baseline (reports/.baseline.json)
  --diff               Compare to baseline — exits 2 on regressions

Advanced:
  --config=FILE        Load config from FILE instead of anzen.conf
  --parallel, -p       Run check modules in parallel
  --remote=HOSTS       Audit remote host(s) over SSH: [user@]host[,[user@]host...];
                       results go to HISTORY_DIR/<host>/ like local runs
  --target=HOST/URL    External endpoint to pentest (own systems only)
  --wan                Also scan WAN/public IP for internet-exposed ports
  --resolve-to=IP      Force all HTTP + port scan to this IP (simulates internet view)
  --remote-pentest=USER@HOST  Run the pentest module from a remote host via SSH
  --schedule=FREQ      Install cron job: daily|weekly|monthly (append :HH:MM for custom time)

History & dashboard:
  --history=DIR        Save this run to DIR/<host>/ (default: HISTORY_DIR in anzen.conf)
  --dashboard=FILE     Build a static HTML dashboard from the history dir and exit
  --explain=ID         Explain one finding of the last run: fix, why it matters,
                       what the fix can break, how to check it (IDs are in the reports)
  --version, -v        Print version and exit

Push agent (hosts upload their own report; the controller never logs in):
  --enrol=URL          On a host: make a key, ask the controller at URL for approval;
                       every full run then uploads its signed report
  --receiver           On the controller: take uploads (needs python3, HISTORY_DIR,
                       AGENT_PUBLIC_URL; listens on AGENT_LISTEN, default 127.0.0.1:8787)
  --agent-list         Pending and approved agents with their codes
  --agent-approve=CODE[:NAME]  Accept the host that printed CODE
  --agent-revoke=NAME  Stop accepting an agent (or drop a pending CODE)
  --agent-rename=OLD:NEW  Rename an agent and its history
  --agent-scan=NAME    Ask a host for a full audit at its next --agent-poll
  --agent-poll         On a host: ask the controller for a scan request (cron, every 5 min)
                       The receiver also serves a web controller for all of this on
                       AGENT_ADMIN_LISTEN (default 127.0.0.1:8788)

Examples:
  ./anzen.sh --html --txt
  ./anzen.sh --html --remediate
  ./anzen.sh --check=ssh --check=kernel --quiet
  ./anzen.sh --json --sarif --diff
  ./anzen.sh --remote=root@10.0.0.5 --html --output=/tmp/remote.html
  ./anzen.sh --schedule=daily:02:30
  ./anzen.sh --strict --json
  ./anzen.sh --check=pentest
  ./anzen.sh --check=pentest_external --target=https://mysite.example.com
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $arg  (try --help)" >&2
            exit 1
            ;;
    esac
done

if $GENERATE_JSON_V2 && [ -n "$PENTEST_REMOTE_HOST" ]; then
    echo "[WARN] --json-v2 does not work with --remote-pentest, no v2 report from the remote host" >&2
fi

export QUIET NO_COLOR PENTEST_TARGET PENTEST_WAN PENTEST_RESOLVE_IP OFFLINE

ALL_MODULES=(system inventory users ssh network network2 packages files secrets
             systemd_hardening tls compiler path_check modules
             services docker_security images logins kernel auditd cve truststore
             drift compromise pentest pentest_external)


# ── Shared utilities (defines _safe_source_config) ───────────────────────────
source "$ANZEN_DIR/lib/utils.sh"

# ── Report paths ──────────────────────────────────────────────────────────────
# Count enabled formats so --output= can be split across several of them
_n_formats=0
for _f in $GENERATE_HTML $GENERATE_TXT $GENERATE_JSON $GENERATE_JSON_V2 $GENERATE_SARIF $GENERATE_CSV; do
    $_f && _n_formats=$((_n_formats + 1))
done

# _report_path EXT — OUTPUT_FILE as-is for a single format, OUTPUT_FILE with
# its extension swapped for EXT when several are enabled, else the default
_report_path() {
    local ext=$1
    if [ -z "$OUTPUT_FILE" ]; then
        echo "$REPORT_DIR/anzen_${TIMESTAMP}.$ext"
    elif [ "$_n_formats" -le 1 ]; then
        echo "$OUTPUT_FILE"
    else
        local base=$OUTPUT_FILE
        [[ "$(basename "$base")" == *.* ]] && base="${base%.*}"
        [[ "$base" == *.sarif ]] && base="${base%.sarif}"
        echo "$base.$ext"
    fi
}

# ── Remote pentest mode ───────────────────────────────────────────────────────
# Runs only pentest_external from a remote SSH host — true internet perspective.
if [ -n "$PENTEST_REMOTE_HOST" ]; then
    if [ -z "$PENTEST_TARGET" ]; then
        echo "ERROR: --remote-pentest requires --target=HOST" >&2; exit 1
    fi
    echo "Pushing anzen to $PENTEST_REMOTE_HOST for internet-perspective pentest..."
    RPEN_TMPDIR=$(ssh "$PENTEST_REMOTE_HOST" "mktemp -d /tmp/anzen.XXXXXX" 2>/dev/null)
    # Embedded in remote shell commands below, so accept only mktemp's shape
    if [[ ! "$RPEN_TMPDIR" =~ ^/tmp/anzen\.[a-zA-Z0-9]+$ ]]; then
        echo "ERROR: could not create temp dir on $PENTEST_REMOTE_HOST" >&2; exit 1
    fi
    # anzen.conf holds tokens and reports/ the findings of this host: they stay here
    tar -czf - -C "$ANZEN_DIR" --exclude=./reports --exclude=./anzen.conf --exclude=./.git . \
        | ssh "$PENTEST_REMOTE_HOST" "umask 077 && tar -xzof - -C $RPEN_TMPDIR" || {
        echo "ERROR: could not copy anzen to $PENTEST_REMOTE_HOST" >&2
        ssh "$PENTEST_REMOTE_HOST" "rm -rf $RPEN_TMPDIR"; exit 1; }
    # Build args: only pentest_external + target, strip remote-pentest flag
    RPEN_ARGS=("--check=pentest_external" "--target=${PENTEST_TARGET}")
    RPEN_FORMATS=()
    $GENERATE_HTML  && RPEN_FORMATS+=(html)
    $GENERATE_JSON  && RPEN_FORMATS+=(json)
    $GENERATE_TXT   && RPEN_FORMATS+=(txt)
    # Written over there, fetched below: the remote directory is removed. With a
    # second format the remote side always names the files out.<format>
    for _f in "${RPEN_FORMATS[@]}"; do RPEN_ARGS+=("--$_f"); done
    [ "${#RPEN_FORMATS[@]}" -eq 1 ] && RPEN_ARGS+=(--csv)
    [ "${#RPEN_FORMATS[@]}" -gt 0 ] && RPEN_ARGS+=("--output=$RPEN_TMPDIR/out.x")
    $QUIET          && RPEN_ARGS+=("--quiet")
    echo "Running pentest from $PENTEST_REMOTE_HOST → ${PENTEST_TARGET##*@} ..."
    ssh "$PENTEST_REMOTE_HOST" "bash $RPEN_TMPDIR/anzen.sh $(printf '%q ' "${RPEN_ARGS[@]}")"
    RPEN_RC=$?
    mkdir -p "$REPORT_DIR" 2>/dev/null
    _n_formats=${#RPEN_FORMATS[@]}
    for _f in "${RPEN_FORMATS[@]}"; do
        _dest=$(_report_path "$_f")
        if ssh "$PENTEST_REMOTE_HOST" "cat $RPEN_TMPDIR/out.$_f" > "$_dest" && [ -s "$_dest" ]; then
            echo "Report: $_dest"
        else
            echo "ERROR: no $_f report from $PENTEST_REMOTE_HOST in $_dest" >&2; RPEN_RC=1
        fi
    done
    ssh "$PENTEST_REMOTE_HOST" "rm -rf $RPEN_TMPDIR"
    exit "$RPEN_RC"
fi

# ── Schedule mode ─────────────────────────────────────────────────────────────
if [ -n "$SCHEDULE" ]; then
    SCHED_FREQ="${SCHEDULE%%:*}"
    if [ "$SCHEDULE" = "$SCHED_FREQ" ]; then
        CRON_HOUR=6; CRON_MIN=0
    elif [[ "${SCHEDULE#*:}" =~ ^([01]?[0-9]|2[0-3]):([0-5][0-9])$ ]]; then
        CRON_HOUR="${BASH_REMATCH[1]}"
        CRON_MIN="${BASH_REMATCH[2]}"
    else
        SCHED_FREQ=invalid
    fi
    case "$SCHED_FREQ" in
        daily)   CRON_TIME="$CRON_MIN $CRON_HOUR * * *" ;;
        weekly)  CRON_TIME="$CRON_MIN $CRON_HOUR * * 1" ;;
        monthly) CRON_TIME="$CRON_MIN $CRON_HOUR 1 * *" ;;
        *)       echo "Invalid schedule: $SCHEDULE (use daily|weekly|monthly, optionally :HH:MM)" >&2; exit 1 ;;
    esac
    _cfg=""
    [ -n "$CONFIG_FILE" ] && _cfg=" --config=$(printf '%q' "$(realpath "$CONFIG_FILE")")"
    [ -n "$HISTORY_ARG" ] && _cfg+=" --history=$(printf '%q' "$(realpath -m "$HISTORY_ARG")")"
    $PARALLEL && _cfg+=" --parallel"
    [ -n "$REMOTE_HOST" ] && _cfg+=" --remote=$(printf '%q' "$REMOTE_HOST")"
    # What else was asked for: --offline above all, without it the job uses the network
    for arg in "$@"; do
        case $arg in
            --offline|--strict|--html|--json-v2|--sarif|--csv|--check=*|--target=*|--wan|--resolve-to=*)
                _cfg+=" $(printf '%q' "$arg")" ;;
        esac
    done
    # cron ends the command at a bare %
    _cfg=${_cfg//%/\\%}
    # One entry per target set: the local audit and each fleet keep their own line
    _mark="# anzen:${REMOTE_HOST:-local}"
    CRON_CMD="$CRON_TIME $ANZEN_DIR/anzen.sh --quiet --txt --json$_cfg 2>&1 | logger -t anzen $_mark"
    # Replace the entry with the same marker; for the local audit also drop a
    # legacy entry from before markers existed (anzen.sh, no "# anzen:" tag)
    if ! ( crontab -l 2>/dev/null | awk -v mark="$_mark" -v is_local="${REMOTE_HOST:+0}" '
          # At the end only: "web1" must not remove the entry of "web1,web2"
          substr($0, length($0) - length(mark) + 1) == mark { next }
          is_local != "0" && /anzen\.sh/ && !/# anzen:/ { next }
          { print }'
      echo "$CRON_CMD" ) | crontab -; then
        echo "ERROR: crontab did not take the entry, nothing is scheduled: $CRON_CMD" >&2; exit 1
    fi
    echo "Scheduled ($SCHEDULE): $CRON_CMD"
    exit 0
fi

# ── Load config ───────────────────────────────────────────────────────────────
if [ -n "$CONFIG_FILE" ]; then
    if [ -f "$CONFIG_FILE" ]; then
        _safe_source_config "$CONFIG_FILE" || exit 1
    else
        echo "Config not found: $CONFIG_FILE" >&2; exit 1
    fi
fi
source "$ANZEN_DIR/lib/config.sh"

# ── Privilege check ───────────────────────────────────────────────────────────
# (not for the receiver's internal calls: their stdout is the HTTP answer)
if [ "$AGENT_MODE" != op ] && [ -z "$EXPLAIN" ] && [ "$EUID" -ne 0 ] && ! sudo -n true 2>/dev/null; then
    echo "[WARN] Not running as root and no passwordless sudo — some checks may be incomplete."
fi

# ── Findings temp file ────────────────────────────────────────────────────────
# In a directory of its own: the files next to it (.tmp, .times, .meta, .run)
# have fixed names, and in /tmp another user could put a link there first
RUN_DIR=$(umask 077; mktemp -d /tmp/anzen_findings.XXXXXX) || {
    echo "ERROR: could not create a temporary directory in /tmp" >&2; exit 1; }
trap 'rm -rf "$RUN_DIR"' EXIT
FINDINGS_FILE="$RUN_DIR/findings"
# Per-module run time, "MODULE<TAB>SECONDS" (summary and JSON report)
TIMES_FILE="${FINDINGS_FILE}.times"
# Removed when a finding could not be written: that also works on a full disk
FINDINGS_COMPLETE="$RUN_DIR/complete"
export FINDINGS_FILE TIMES_FILE FINDINGS_COMPLETE
( umask 077; : > "$FINDINGS_FILE"; : > "${FINDINGS_FILE}.meta"; : > "${FINDINGS_FILE}.run"; : > "$FINDINGS_COMPLETE" ) || exit 1

# ── Load libraries ────────────────────────────────────────────────────────────
source "$ANZEN_DIR/lib/os_detect.sh"
source "$ANZEN_DIR/lib/http_probe.sh"
source "$ANZEN_DIR/lib/output.sh"
# shellcheck source=lib/finding.sh
source "$ANZEN_DIR/lib/finding.sh"
source "$ANZEN_DIR/lib/report_html.sh"
source "$ANZEN_DIR/lib/report_txt.sh"
source "$ANZEN_DIR/lib/report_json.sh"
# shellcheck source=lib/report_json_v2.sh
source "$ANZEN_DIR/lib/report_json_v2.sh"
source "$ANZEN_DIR/lib/report_sarif.sh"
source "$ANZEN_DIR/lib/report_csv.sh"
source "$ANZEN_DIR/lib/controls.sh"
# shellcheck source=lib/lessons.sh
source "$ANZEN_DIR/lib/lessons.sh"
source "$ANZEN_DIR/lib/baseline.sh"
source "$ANZEN_DIR/lib/remediate.sh"
# shellcheck source=lib/remediate_ansible.sh
source "$ANZEN_DIR/lib/remediate_ansible.sh"
source "$ANZEN_DIR/lib/notify.sh"
source "$ANZEN_DIR/lib/history.sh"
source "$ANZEN_DIR/lib/agent.sh"

[ -n "$HISTORY_ARG" ] && HISTORY_DIR="$HISTORY_ARG"
# A --check run covers a few modules: saved to history it would make the next
# full run report every other FAIL as new, so it stays out of history,
# notifications and the heartbeat unless --history= asks for it
PARTIAL_RUN=false
[ "${#CHECKS[@]}" -gt 0 ] && [ -z "$HISTORY_ARG" ] && PARTIAL_RUN=true

# ── Dashboard mode (reads history, runs no checks) ────────────────────────────
if [ -n "$DASHBOARD_ONLY" ]; then
    if [ -z "${HISTORY_DIR:-}" ] || [ ! -d "$HISTORY_DIR" ]; then
        echo "ERROR: --dashboard needs an existing history dir (--history=DIR or HISTORY_DIR)" >&2
        exit 1
    fi
    generate_dashboard "$HISTORY_DIR" "$DASHBOARD_ONLY" || exit 1
    echo "Dashboard: $DASHBOARD_ONLY"
    exit 0
fi

# ── Explain mode (reads the last JSON report, runs no checks) ─────────────────
if [ -n "$EXPLAIN" ]; then
    # Newest first: this host's history, then reports/ (--json runs)
    mapfile -t _explain_files < <(
        { [ -n "${HISTORY_DIR:-}" ] && history_latest "$HISTORY_DIR"
          ls -1t "$REPORT_DIR"/anzen_*.json 2>/dev/null | head -5; } | awk 'NF')
    if [ "${#_explain_files[@]}" -eq 0 ]; then
        echo "ERROR: --explain reads the last JSON report: run 'anzen --json' first (or set HISTORY_DIR)" >&2
        exit 1
    fi
    for _f in "${_explain_files[@]}"; do
        lesson_explain "$EXPLAIN" "$_f" && exit 0
    done
    echo "ERROR: no finding '$EXPLAIN' in the last report (${_explain_files[0]}). The txt and HTML reports and the dashboard show the IDs" >&2
    exit 1
fi

# ── Push agent modes (run no checks) ──────────────────────────────────────────
if [ -n "$AGENT_MODE" ]; then
    case "$AGENT_MODE:$AGENT_ARG" in
        enrol:*)    agent_enrol "$AGENT_ARG" ;;
        receiver:*) agent_receiver ;;
        list:*)     agent_list ;;
        approve:*)  agent_approve "$AGENT_ARG" ;;
        revoke:*)   agent_revoke "$AGENT_ARG" ;;
        rename:*:*) agent_rename "${AGENT_ARG%%:*}" "${AGENT_ARG#*:}" ;;
        scan:*)     agent_scan_request "$AGENT_ARG" ;;
        poll:*)     agent_poll ;;
        op:state)   agent_state ;;
        op:poll)    agent_poll_receive "${ANZEN_AGENT_ID:-}" "${ANZEN_AGENT_SIG:-}" "${ANZEN_AGENT_BODY:-}" ;;
        op:script)  agent_enrol_script ;;
        op:tarball) agent_tarball ;;
        op:enrol)   agent_enrol_receive "${ANZEN_AGENT_BODY:-}" "${ANZEN_AGENT_NAME:-}" ;;
        op:report)  agent_report_receive "${ANZEN_AGENT_ID:-}" "${ANZEN_AGENT_SIG:-}" "${ANZEN_AGENT_BODY:-}" ;;
        *)          echo "Unknown --agent-op: $AGENT_ARG" >&2; false ;;
    esac
    exit $?
fi

# ── Remote / fleet mode (--remote=host1,host2) ────────────────────────────────
if [ -n "$REMOTE_HOST" ]; then
    source "$ANZEN_DIR/lib/fleet.sh"
    # Only scan-shaping flags travel; reports/history/notify stay local
    _fleet_args=()
    for arg in "$@"; do
        case $arg in
            --check=*|--parallel|-p|--strict|--quiet|-q|--no-color|--offline|--target=*|--wan|--resolve-to=*)
                _fleet_args+=("$arg") ;;
            --baseline|--diff|--remediate|--ansible|--debug)
                echo "[WARN] $arg does not work with --remote, run it on the host itself" >&2 ;;
        esac
    done
    run_fleet "$REMOTE_HOST" "${_fleet_args[@]}"
    exit $?
fi

# ── Debug trace ───────────────────────────────────────────────────────────────
# Checks hide expected errors with 2>/dev/null, which also hides real ones (a
# find option a distro rejects); the trace shows each command with file:line
if $DEBUG; then
    DEBUG_LOG="$REPORT_DIR/anzen_debug_${TIMESTAMP}.log"
    # reports/ may belong to root from an earlier sudo run: fall back to /tmp
    if ! { mkdir -p "$REPORT_DIR" && (umask 077; : > "$DEBUG_LOG"); } 2>/dev/null; then
        DEBUG_LOG=$(umask 077; mktemp /tmp/anzen_debug.XXXXXX) || exit 1
    fi
    exec {BASH_XTRACEFD}>>"$DEBUG_LOG"
    PS4='+ ${BASH_SOURCE[0]##*/}:${LINENO} ${FUNCNAME[0]:-main}: '
    echo "Debug trace: $DEBUG_LOG" >&2
    set -x
fi

# ── Accepted risks ────────────────────────────────────────────────────────────
if [ -f "$ACCEPT_FILE" ]; then
    _trusted_file "$ACCEPT_FILE" || exit 1
    load_accepted "$ACCEPT_FILE"
fi

for check_file in "$ANZEN_DIR"/lib/checks/*.sh; do
    if ! bash -n "$check_file" 2>/dev/null; then
        echo "[WARN] Syntax error in $check_file — skipping" >&2
        continue
    fi
    # shellcheck source=/dev/null
    source "$check_file"
done

# ── Plugins and custom checks ────────────────────────────────────────────────
# _load_module_file FILE — source a plugin or custom check and add it to
# ALL_MODULES. They run as root, so the anzen.conf ownership rule applies
UNLOADED_MODULES=()
_load_module_file() {
    local f=$1 name
    name=$(basename "$f" .sh)
    _trusted_file "$f" || { UNLOADED_MODULES+=("$name"); return 0; }
    if ! bash -n "$f" 2>/dev/null; then
        echo "[WARN] Syntax error in $f — skipping" >&2
        UNLOADED_MODULES+=("$name")
        return 0
    fi
    # A second ssh.sh would replace run_ssh_check and run it twice
    if [[ " ${ALL_MODULES[*]} " == *" $name "* ]]; then
        echo "[WARN] $f: module '$name' is already loaded — skipping" >&2
        return 0
    fi
    # shellcheck source=/dev/null
    source "$f"
    ALL_MODULES+=("$name")
}

# PLUGINS: names from the plugins/ catalogue that ships with anzen
for _p in ${PLUGINS:-}; do
    if [[ "$_p" =~ ^[a-z0-9_]+$ ]] && [ -f "$ANZEN_DIR/plugins/$_p.sh" ]; then
        _load_module_file "$ANZEN_DIR/plugins/$_p.sh"
    else
        echo "[WARN] Unknown plugin '$_p' (available: $(cd "$ANZEN_DIR/plugins" 2>/dev/null && ls -1 -- *.sh 2>/dev/null | sed 's/\.sh$//' | tr '\n' ' '))" >&2
    fi
done
unset _p

# CUSTOM_CHECKS_DIR: site-specific modules kept outside this repo. Each
# <name>.sh must define run_<name>_check
if [ -n "${CUSTOM_CHECKS_DIR:-}" ]; then
    for check_file in "$CUSTOM_CHECKS_DIR"/*.sh; do
        [ -f "$check_file" ] && _load_module_file "$check_file"
    done
fi

# Reject unknown --check values instead of silently running nothing
for _c in "${CHECKS[@]}"; do
    [[ " ${ALL_MODULES[*]} " == *" $_c "* ]] && continue
    echo "Unknown module: $_c  (valid: ${ALL_MODULES[*]})" >&2
    exit 1
done
for _c in "${CHECKS[@]}"; do
    [[ " ${EXCLUDE_CHECKS:-} " == *" $_c "* ]] && echo "[WARN] Module $_c not run, it is in EXCLUDE_CHECKS" >&2
done
unset _c

# ── Banner ────────────────────────────────────────────────────────────────────
if [ "$QUIET" = "false" ]; then
    echo -e "\n${BOLD}${CYAN}   安全  Anzen $ANZEN_VERSION — Linux Security Audit${NC}"
    echo -e "${CYAN}   Host: $(_hostname)  |  OS: $OS_PRETTY${NC}"
    echo -e "${CYAN}   $(date)${NC}\n"
fi

# ── Module runner ─────────────────────────────────────────────────────────────
# Warn about any module whose run function failed to load
_missing_mods=()
for _m in "${ALL_MODULES[@]}"; do
    declare -f "run_${_m}_check" &>/dev/null || _missing_mods+=("$_m")
done
if [ "${#_missing_mods[@]}" -gt 0 ]; then
    echo "[WARN] Modules missing run function (load failed?): ${_missing_mods[*]}" >&2
fi
unset _missing_mods _m

_should_run() {
    for ex in ${EXCLUDE_CHECKS:-}; do [ "$ex" = "$1" ] && return 1; done
    [ "${#CHECKS[@]}" -eq 0 ] && return 0
    for c in "${CHECKS[@]}"; do [ "$c" = "$1" ] && return 0; done
    return 1
}

_run_module() {
    local name=$1 t0=$SECONDS
    local func="run_${name}_check"
    command -v "$func" &>/dev/null && _should_run "$name" || return 0
    _f_module "$name"
    $func
    printf '%s\t%d\n' "$name" $(( SECONDS - t0 )) >> "$TIMES_FILE"
    return 0
}

# ── Run checks ────────────────────────────────────────────────────────────────
if $PARALLEL; then
    PARALLEL_DIR="$RUN_DIR/parallel"
    mkdir "$PARALLEL_DIR" || exit 1

    for mod in "${ALL_MODULES[@]}"; do
        _should_run "$mod" || continue
        (
            # shellcheck disable=SC2030
            FINDINGS_FILE="$PARALLEL_DIR/${mod}.findings"
            touch "$FINDINGS_FILE"
            export FINDINGS_FILE
            _run_module "$mod" > "$PARALLEL_DIR/${mod}.out" 2>&1
        ) &
    done
    wait

    for mod in "${ALL_MODULES[@]}"; do
        [ -f "$PARALLEL_DIR/${mod}.out" ] && cat "$PARALLEL_DIR/${mod}.out"
        # shellcheck disable=SC2031
        [ ! -f "$PARALLEL_DIR/${mod}.findings" ] || cat "$PARALLEL_DIR/${mod}.findings" >> "$FINDINGS_FILE" || rm -f "$FINDINGS_COMPLETE"
        # shellcheck disable=SC2031
        [ -f "$PARALLEL_DIR/${mod}.findings.meta" ] && cat "$PARALLEL_DIR/${mod}.findings.meta" >> "${FINDINGS_FILE}.meta"
        # shellcheck disable=SC2031
        [ -f "$PARALLEL_DIR/${mod}.findings.run" ] && cat "$PARALLEL_DIR/${mod}.findings.run" >> "${FINDINGS_FILE}.run"
    done
    # Set in the subshell of the system module: the report headers need it
    ANZEN_PUBLIC_IP=$(sed -n 's/^INFO\t[^\t]*\tPublic IP:  \([^\t]*\)\t.*/\1/p' "$FINDINGS_FILE" | head -1)
else
    for mod in "${ALL_MODULES[@]}"; do
        _run_module "$mod"
    done
fi
# For the v2 report. A selected module without a run time did not reach its end
# shellcheck disable=SC2031
{
    # No "cut | grep -q": with pipefail, cut can fail when grep stops reading early
    ran=$'\n'$(cut -f1 "$TIMES_FILE" 2>/dev/null)$'\n'
    for mod in "${ALL_MODULES[@]}"; do
        if ! _should_run "$mod"; then printf 'not_selected\t%s\n' "$mod"
        elif [[ $ran == *$'\n'"$mod"$'\n'* ]]; then printf 'run\t%s\n' "$mod"
        else printf 'failed\t%s\n' "$mod"; fi
    done
    for mod in "${UNLOADED_MODULES[@]}"; do printf 'failed\t%s\n' "$mod"; done
} >> "${FINDINGS_FILE}.run"

# No score, history or heartbeat from a part of the findings
if [ ! -e "$FINDINGS_COMPLETE" ]; then
    echo "ERROR: findings were lost, /tmp is full or not writable. No report from this run" >&2
    exit 1
fi
_dead=$(sed -n 's/^failed\t//p' "${FINDINGS_FILE}.run" | paste -sd' ' -)
[ -z "$_dead" ] || echo "[WARN] Modules that did not run to the end, their findings are missing: $_dead" >&2
unset _dead

# ── Summary ───────────────────────────────────────────────────────────────────
print_summary

# ── History ───────────────────────────────────────────────────────────────────
NEW_FAILS=""
if $PARTIAL_RUN; then
    [ -n "${HISTORY_DIR:-}${NOTIFY_CMD:-}${NOTIFY_NTFY_URL:-}${HEARTBEAT_URL:-}" ] && \
        echo -e "${CYAN}  Partial run (--check): not saved to history, no notification or heartbeat${NC}"
elif [ -n "${HISTORY_DIR:-}" ]; then
    # First run for this host: nothing to compare with, so nothing is "new"
    _prev=$(history_latest "$HISTORY_DIR")
    [ -n "$_prev" ] && NEW_FAILS=$(history_new_fails "$_prev")
    unset _prev
    if _hf=$(history_save "$HISTORY_DIR"); then echo -e "${BOLD}${CYAN}  History   : $_hf${NC}"
    else echo "[WARN] This run was not saved to $HISTORY_DIR" >&2; fi
    unset _hf
    if [ -n "${DASHBOARD_FILE:-}" ]; then
        generate_dashboard "$HISTORY_DIR" "$DASHBOARD_FILE" && \
            echo -e "${BOLD}${CYAN}  Dashboard : $DASHBOARD_FILE${NC}"
    fi
fi

# ── Notify + heartbeat ────────────────────────────────────────────────────────
if ! $PARTIAL_RUN; then
    _nf=$(grep -c "^FAIL	" "$FINDINGS_FILE" 2>/dev/null) || _nf=0
    notify_run "$_nf" "$(_overall_score)" "$NEW_FAILS"
    unset _nf
    heartbeat
fi

# ── Push agent: an enrolled host uploads this run to its controller ───────────
if ! $PARTIAL_RUN && [ "$OFFLINE" != true ] && agent_enrolled; then
    _pj=$(umask 077; mktemp)
    generate_json_report "$_pj"
    _pu=$(agent_push "$_pj") && echo -e "${BOLD}${CYAN}  Pushed    : $_pu${NC}"
    rm -f "$_pj"
    unset _pj _pu
fi

mkdir -p "$REPORT_DIR" 2>/dev/null

# _report LABEL FILE COMMAND [ARG...] — write one report, say where it is or that it failed
REPORT_LOST=false
_report() {
    local label=$1 file=$2; shift 2
    if "$@" "$file"; then
        printf '%b  %-10s: %s%b\n' "$BOLD$CYAN" "$label" "$file" "$NC"
    else
        echo "ERROR: could not write the $label report to $file" >&2
        REPORT_LOST=true
    fi
}

# ── HTML ──────────────────────────────────────────────────────────────────────
if $GENERATE_HTML; then
    HTML_FILE=$(_report_path html)
    _report HTML "$HTML_FILE" generate_html_report
fi

# ── Text ──────────────────────────────────────────────────────────────────────
if $GENERATE_TXT; then
    TXT_FILE=$(_report_path txt)
    _report Text "$TXT_FILE" generate_txt_report
fi

# ── JSON ──────────────────────────────────────────────────────────────────────
if $GENERATE_JSON; then
    JSON_FILE=$(_report_path json)
    _report JSON "$JSON_FILE" generate_json_report
fi

# ── JSON v2 ───────────────────────────────────────────────────────────────────
if $GENERATE_JSON_V2; then
    # Not anzen_*.json: --explain and the TUI read those as v1 reports
    JSON_V2_FILE="$REPORT_DIR/anzen-v2_${TIMESTAMP}.json"
    [ -n "$OUTPUT_FILE" ] && JSON_V2_FILE=$(_report_path v2.json)
    _report "JSON v2" "$JSON_V2_FILE" generate_json_v2_report
fi

# ── SARIF ─────────────────────────────────────────────────────────────────────
if $GENERATE_SARIF; then
    SARIF_FILE=$(_report_path sarif.json)
    _report SARIF "$SARIF_FILE" generate_sarif_report
fi

# ── CSV ───────────────────────────────────────────────────────────────────────
if $GENERATE_CSV; then
    CSV_FILE=$(_report_path csv)
    _report CSV "$CSV_FILE" generate_csv_report
fi

# ── Remediate ─────────────────────────────────────────────────────────────────
if $GENERATE_REMEDIATE; then
    REMEDIATE_FILE="$REPORT_DIR/remediate_${TIMESTAMP}.sh"
    if REMEDY_COUNT=$(generate_remediate_script "$REMEDIATE_FILE"); then
        echo -e "${BOLD}${CYAN}  Remediate : $REMEDIATE_FILE ($REMEDY_COUNT commands)${NC}"
    else
        echo "ERROR: could not write $REMEDIATE_FILE" >&2; REPORT_LOST=true
    fi
fi
if $GENERATE_ANSIBLE; then
    PLAYBOOK_FILE="$REPORT_DIR/remediate_${TIMESTAMP}.yml"
    if REMEDY_COUNT=$(generate_ansible_playbook "$PLAYBOOK_FILE"); then
        echo -e "${BOLD}${CYAN}  Ansible   : $PLAYBOOK_FILE ($REMEDY_COUNT findings)${NC}"
    else
        echo "ERROR: could not write $PLAYBOOK_FILE" >&2; REPORT_LOST=true
    fi
fi

# ── Diff ──────────────────────────────────────────────────────────────────────
# Before --baseline, which replaces what it compares with. Both options without
# a baseline yet: nothing to compare, this run becomes the first one
DIFF_EXIT=0
if $DIFF && { ! $BASELINE || [ -f "$BASELINE_FILE" ]; }; then
    diff_baseline || DIFF_EXIT=1
fi

# ── Baseline ──────────────────────────────────────────────────────────────────
if $BASELINE; then
    save_baseline || REPORT_LOST=true
fi

echo ""

# ── Exit code ─────────────────────────────────────────────────────────────────
# shellcheck disable=SC2031
FAIL_COUNT=$(grep -c "^FAIL	" "$FINDINGS_FILE" 2>/dev/null) || FAIL_COUNT=0
WARN_COUNT=$(grep -c "^WARN	" "$FINDINGS_FILE" 2>/dev/null) || WARN_COUNT=0
$REPORT_LOST && exit 1
# First: a regression is a new FAIL, so the FAIL rule would always hide it
[ "$DIFF_EXIT" -gt 0 ] && exit 2
[ "$((10#${FAIL_COUNT:-0}))" -gt 0 ] && exit 1
[ "$STRICT" = "true" ] && [ "$((10#${WARN_COUNT:-0}))" -gt 0 ] && exit 1
exit 0
