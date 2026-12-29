#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/packages.sh — OS-aware package update checks

# _pkg_names SIMULATION — first ten package names of apt-get's "Inst" lines
_pkg_names() { awk '/^Inst/ { if (++n <= 10) printf "%s ", $2 }' <<< "$1"; }

run_packages_check() {
    section "Package Updates"

    case "$OS_FAMILY" in
        debian)
            # Check list staleness without running apt-get update
            if [ -d /var/lib/apt/lists ]; then
                NEWEST=$(find /var/lib/apt/lists -maxdepth 1 -name "*Packages*" -printf '%T@\n' 2>/dev/null | sort -n | tail -1)
                if [ -n "$NEWEST" ]; then
                    AGE_H=$(( ($(date +%s) - ${NEWEST%.*}) / 3600 ))
                    if [ "$AGE_H" -gt 48 ]; then
                        f_evidence command "find /var/lib/apt/lists" "newest list from $(date -d "@${NEWEST%.*}" +%F 2>/dev/null)"
                        warn "Package lists are stale (${AGE_H}h old)"
                        remedy "apt-get update"
                    else
                        info "Package lists last updated: ${AGE_H}h ago"
                    fi
                fi
            fi

            local sim sim_ok=true
            sim=$(apt-get --just-print upgrade 2>/dev/null) || sim_ok=false
            SECURITY_UPDATES=$(echo "$sim" | grep -i security | grep "^Inst" | wc -l)
            ALL_UPDATES=$(echo "$sim" | grep "^Inst" | wc -l)

            if [ "$SECURITY_UPDATES" -gt 0 ]; then
                f_evidence command "apt-get --just-print upgrade" "$SECURITY_UPDATES of $ALL_UPDATES from a security archive: $(_pkg_names "$(grep -i security <<< "$sim")")"
                fail "$SECURITY_UPDATES security updates pending ($ALL_UPDATES total)"
                remedy "apt-get upgrade -y"
            elif [ "$ALL_UPDATES" -gt 0 ]; then
                f_evidence command "apt-get --just-print upgrade" "$ALL_UPDATES packages: $(_pkg_names "$sim")"
                warn "$ALL_UPDATES package updates pending (none flagged as security)"
                remedy "apt-get upgrade -y"
            elif ! $sim_ok; then
                f_status error
                f_evidence command "apt-get --just-print upgrade" "exit status not 0"
                warn "Could not check for package updates: apt-get failed"
                remedy "# run apt-get check and apt-get --just-print upgrade to see the error"
            elif [ -z "${NEWEST:-}" ]; then
                # apt compares with its downloaded lists: none means it knows of no update
                f_status error
                f_evidence command "find /var/lib/apt/lists" "no package lists"
                warn "Could not check for package updates: no package lists downloaded"
                remedy "apt-get update"
            else
                f_evidence command "apt-get --just-print upgrade" "0 packages to upgrade"
                ok "All packages up to date"
            fi

            if dpkg -l unattended-upgrades &>/dev/null 2>&1; then
                STATUS=$(systemctl is-active unattended-upgrades 2>/dev/null)
                if [ "$STATUS" = "active" ]; then
                    ok "unattended-upgrades is active"
                else
                    warn "unattended-upgrades installed but not active"
                    remedy "systemctl enable --now unattended-upgrades"
                fi
            else
                warn "unattended-upgrades not installed"
                remedy "apt-get install -y unattended-upgrades && echo unattended-upgrades unattended-upgrades/enable_auto_updates boolean true | debconf-set-selections && dpkg-reconfigure -f noninteractive unattended-upgrades"
            fi
            ;;

        rhel)
            if command -v dnf &>/dev/null; then
                # Exit status: 0 no updates, 100 updates, 1 error
                local sec all rc dnf_ok=true
                sec=$(_priv dnf check-update --security -q 2>/dev/null); rc=$?
                [ "$rc" -eq 0 ] || [ "$rc" -eq 100 ] || dnf_ok=false
                all=$(_priv dnf check-update -q 2>/dev/null); rc=$?
                [ "$rc" -eq 0 ] || [ "$rc" -eq 100 ] || dnf_ok=false
                SECURITY_UPDATES=$(echo "$sec" | grep -v "^$\|^Last\|^Loaded" | wc -l)
                ALL_UPDATES=$(echo "$all" | grep -v "^$\|^Last\|^Loaded" | wc -l)
                if [ "$SECURITY_UPDATES" -gt 0 ]; then
                    f_evidence command "dnf check-update --security" "$SECURITY_UPDATES of $ALL_UPDATES packages"
                    fail "$SECURITY_UPDATES security updates pending ($ALL_UPDATES total)"
                    remedy "dnf update --security -y"
                elif [ "$ALL_UPDATES" -gt 0 ]; then
                    f_evidence command "dnf check-update" "$ALL_UPDATES packages"
                    warn "$ALL_UPDATES updates pending"
                    remedy "dnf update -y"
                elif ! $dnf_ok; then
                    f_status error
                    f_evidence command "dnf check-update" "exit status $rc"
                    warn "Could not check for package updates: dnf check-update failed"
                    remedy "# run dnf check-update to see the error"
                else
                    ok "All packages up to date"
                fi
                if rpm -q dnf-automatic &>/dev/null; then
                    STATUS=$(systemctl is-active dnf-automatic.timer 2>/dev/null)
                    [ "$STATUS" = "active" ] && ok "dnf-automatic.timer active" \
                        || { warn "dnf-automatic timer not active"; remedy "systemctl enable --now dnf-automatic.timer"; }
                else
                    warn "dnf-automatic not installed"
                    remedy "dnf install -y dnf-automatic && systemctl enable --now dnf-automatic.timer"
                fi
            fi
            ;;

        arch)
            UPDATES=$(_priv pacman -Qu 2>/dev/null | wc -l)
            if [ "$UPDATES" -gt 0 ]; then
                warn "$UPDATES package updates available"
                remedy "pacman -Syu"
            else
                ok "All packages up to date"
            fi
            ;;

        alpine)
            local apk_out apk_ok=true
            apk_out=$(_priv apk version 2>/dev/null) || apk_ok=false
            UPDATES=$(echo "$apk_out" | grep -c "<" || true)
            if [ "$UPDATES" -gt 0 ]; then
                warn "$UPDATES package updates available"
                remedy "apk upgrade"
            elif ! $apk_ok; then
                f_status error
                f_evidence command "apk version" "exit status not 0"
                warn "Could not check for package updates: apk version failed"
            else
                ok "All packages up to date"
            fi
            ;;

        *)
            info "Package manager '$PKG_MGR' — manual update check required"
            ;;
    esac

    # ── CVE scan ──────────────────────────────────────────────────────────────
    # trivy scans run in the cve module; debsecan is the fallback without it
    if command -v trivy &>/dev/null; then
        return 0
    fi
    if command -v debsecan &>/dev/null && [ "${OS_FAMILY:-}" = "debian" ]; then
        local _suite _vuln_count _cves
        _suite=$(lsb_release -cs 2>/dev/null || echo "")
        if ! _cves=$(debsecan ${_suite:+--suite "$_suite"} --format summary 2>/dev/null); then
            f_status error
            f_evidence command "debsecan --format summary" "exit status not 0"
            warn "CVE scan with debsecan failed (it downloads its vulnerability list)"
            return 0
        fi
        _vuln_count=$(grep -c "^CVE" <<< "$_cves" || true)
        if [ "$((10#${_vuln_count:-0}))" -gt 0 ]; then
            f_evidence command "debsecan --format summary" "$_vuln_count lines, first: $(grep "^CVE" <<< "$_cves" | head -5 | awk '{ printf "%s %s, ", $1, $2 }')"
            warn "$_vuln_count CVE(s) reported by debsecan"
            remedy "debsecan${_suite:+ --suite $(_q "$_suite")} --format detail | less"
        else
            ok "No known CVEs (debsecan)"
        fi
    else
        info "No CVE scanner found — install trivy (cve module) for vulnerability scanning"
    fi
}
