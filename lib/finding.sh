#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# lib/finding.sh — optional details of a finding for the v2 JSON report
# (docs/finding-v2.md). A check calls f_* before ok/warn/fail/info; _record_as
# in lib/output.sh then writes them as one line of $FINDINGS_FILE.meta:
#   MODULE CHECK_ID STATUS ASSET_ID RESOURCE_TYPE RESOURCE_NAME CVSS EVIDENCE
# $FINDINGS_FILE.run says what the run covered, as "KIND<TAB>NAME": "run",
# "not_selected" or "failed" with a module, "cut" with a check.
# No subprocess here: this runs for every finding.

_F_MODULE=""

_f_clear() {
    _F_CHECK="" _F_STATUS="" _F_ASSET="" _F_RTYPE="" _F_RNAME="" _F_CVSS="" _F_EVIDENCE=""
}
_f_clear

# _f_module NAME — the module that runs now; drops details left by the last one
_f_module() { _F_MODULE=$1; _f_clear; }

# _f_clean VALUE — sets _F_OUT to VALUE as one short line. Control bytes
# (tab, newline, the 0x1e/0x1f separators) become spaces
_f_clean() {
    _F_OUT=$1
    [ "${#_F_OUT}" -le 1000 ] || _F_OUT="${_F_OUT:0:1000} [truncated]"
    local LC_ALL=C   # an invalid UTF-8 byte must not stop the match
    _F_OUT="${_F_OUT//[[:cntrl:]]/ }"
}

f_check()    { _f_clean "${1:-}"; _F_CHECK=$_F_OUT; }
f_asset()    { _f_clean "${1:-}"; _F_ASSET=$_F_OUT; }
f_resource() { _f_clean "${1:-}"; _F_RTYPE=$_F_OUT; _f_clean "${2:-}"; _F_RNAME=$_F_OUT; }
f_cvss()     { _f_clean "${1:-}|${2:-}|${3:-}"; _F_CVSS=$_F_OUT; }

f_status() {
    case "${1:-}" in
        error|manual|not_applicable) _F_STATUS=$1 ;;
        # A typo must not turn a check that could not run into a pass
        *) echo "[WARN] f_status: unknown status '${1:-}', using error" >&2; _F_STATUS=error ;;
    esac
}

_f_evidence_add() {
    local type source
    _f_clean "$1"; type=$_F_OUT
    _f_clean "$2"; source=$_F_OUT
    _f_clean "$3"
    _F_EVIDENCE+="${_F_EVIDENCE:+$'\x1e'}$type"$'\x1f'"$source"$'\x1f'"$_F_OUT"$'\x1f'"$4"
}
f_evidence()          { _f_evidence_add "${1:-}" "${2:-}" "${3:-}" false; }
f_evidence_redacted() { _f_evidence_add "${1:-}" "${2:-}" "[redacted]" true; }

# f_cut CHECK_ID... — the list of findings of these checks stopped at its limit, so
# there can be more. Not tied to the next finding
f_cut() { printf 'cut\t%s\n' "$@" >> "${FINDINGS_FILE}.run"; }

# _f_record LEVEL [accepted] — write the line for the finding just recorded.
# STATUS stays empty for a plain INFO: the report leaves it out
_f_record() {
    local status=${2:-$_F_STATUS}
    if [ -z "$status" ]; then
        case $1 in OK) status=pass ;; WARN|FAIL) status=fail ;; esac
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$_F_MODULE" "$_F_CHECK" "$status" "$_F_ASSET" \
        "$_F_RTYPE" "$_F_RNAME" "$_F_CVSS" "$_F_EVIDENCE" >> "${FINDINGS_FILE}.meta"
    _f_clear
}
