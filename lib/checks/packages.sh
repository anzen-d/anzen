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
                    # A list keeps the date of the server. The directory has the date of the
                    # last new list, the stamps the date of the last good update
                    NEWEST=$({ echo "$NEWEST"; stat -c %Y /var/lib/apt/lists /var/lib/apt/periodic/update-stamp /var/lib/apt/periodic/update-success-stamp 2>/dev/null; } | sort -n | tail -1)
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
            # Without --with-new-pkgs a new kernel is "kept back" and not in the list
            sim=$(apt-get --just-print --with-new-pkgs upgrade 2>/dev/null) || sim_ok=false
            SECURITY_UPDATES=$(echo "$sim" | grep -i security | grep "^Inst" | wc -l)
            ALL_UPDATES=$(echo "$sim" | grep "^Inst" | wc -l)

            if [ "$SECURITY_UPDATES" -gt 0 ]; then
                f_evidence command "apt-get --just-print --with-new-pkgs upgrade" "$SECURITY_UPDATES of $ALL_UPDATES from a security archive: $(_pkg_names "$(grep -i security <<< "$sim")")"
                fail "$SECURITY_UPDATES security updates pending ($ALL_UPDATES total)"
                remedy "apt-get upgrade --with-new-pkgs -y"
            elif [ "$ALL_UPDATES" -gt 0 ]; then
                f_evidence command "apt-get --just-print --with-new-pkgs upgrade" "$ALL_UPDATES packages: $(_pkg_names "$sim")"
                warn "$ALL_UPDATES package updates pending (none flagged as security)"
                remedy "apt-get upgrade --with-new-pkgs -y"
            elif ! $sim_ok; then
                f_status error
                f_evidence command "apt-get --just-print --with-new-pkgs upgrade" "exit status not 0"
                warn "Could not check for package updates: apt-get failed"
                remedy "# run apt-get check and apt-get --just-print --with-new-pkgs upgrade to see the error"
            elif [ -z "${NEWEST:-}" ]; then
                # apt compares with its downloaded lists: none means it knows of no update
                f_status error
                f_evidence command "find /var/lib/apt/lists" "no package lists"
                warn "Could not check for package updates: no package lists downloaded"
                remedy "apt-get update"
            else
                f_evidence command "apt-get --just-print --with-new-pkgs upgrade" "0 packages to upgrade"
                ok "All packages up to date"
            fi

            # dpkg -l also lists a package that was removed but not purged
            if [ "$(dpkg-query -W -f='${db:Status-Status}' unattended-upgrades 2>/dev/null)" = installed ]; then
                STATUS=$(systemctl is-active unattended-upgrades 2>/dev/null)
                # The service only waits for a shutdown. This setting starts the updates
                if [[ $(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null) =~ \"0?\"|^$ ]]; then
                    f_evidence command "apt-config dump APT::Periodic::Unattended-Upgrade" "0 or not set"
                    warn "unattended-upgrades installed but not active"
                    # dpkg-reconfigure leaves an existing file with "0" as it is
                    remedy 'echo "APT::Periodic::Update-Package-Lists \"1\";" > /etc/apt/apt.conf.d/20auto-upgrades && echo "APT::Periodic::Unattended-Upgrade \"1\";" >> /etc/apt/apt.conf.d/20auto-upgrades  # then check with apt-config dump APT::Periodic'
                elif [ "$STATUS" = "active" ]; then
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
                elif [[ $(LC_ALL=C dnf repolist 2>&1) =~ [Nn]o\ repositories ]]; then
                    # DNF 5 ends with status 0 then
                    f_status error
                    f_evidence command "dnf repolist" "no repository is enabled"
                    warn "Could not check for package updates: no repository is enabled"
                    remedy "# enable the repositories of your distribution (RHEL: subscription-manager register), then run dnf check-update"
                else
                    ok "All packages up to date"
                fi
                # DNF 5 (Fedora) has it in a plugin package, with a second timer name
                if rpm -q dnf-automatic &>/dev/null || rpm -q dnf5-plugin-automatic &>/dev/null; then
                    STATUS=$(systemctl is-active dnf-automatic.timer dnf5-automatic.timer 2>/dev/null)
                    grep -qx active <<< "$STATUS" && ok "dnf-automatic.timer active" \
                        || { warn "dnf-automatic timer not active"; remedy "systemctl enable --now dnf-automatic.timer"; }
                else
                    warn "dnf-automatic not installed"
                    remedy "dnf install -y dnf-automatic && systemctl enable --now dnf-automatic.timer"
                fi
            else
                f_status error
                warn "Could not check for package updates: dnf is not installed"
                remedy "# run yum check-update"
            fi
            ;;

        arch)
            UPDATES=$(_priv pacman -Qu 2>/dev/null | wc -l)
            if [ "$UPDATES" -gt 0 ]; then
                warn "$UPDATES package updates available"
                remedy "pacman -Syu"
            elif ! compgen -G "${ANZEN_PACMAN_SYNC:-/var/lib/pacman/sync}/*.db" >/dev/null; then
                f_status error
                f_evidence command "pacman -Qu" "no package database downloaded"
                warn "Could not check for package updates: no package database downloaded"
                remedy "pacman -Syu"
            else
                ok "All packages up to date"
            fi
            ;;

        alpine)
            local apk_out apk_ok=true
            # Without an index apk prints a warning, no package, and status 0
            apk_out=$(_priv apk version 2>&1) || apk_ok=false
            ! grep -q '^WARNING: .*opening' <<< "$apk_out" || apk_ok=false
            apk_out=$(grep -v '^WARNING' <<< "$apk_out")
            UPDATES=$(echo "$apk_out" | grep -c "<" || true)
            if [ "$UPDATES" -gt 0 ]; then
                warn "$UPDATES package updates available"
                remedy "apk upgrade"
            elif ! $apk_ok; then
                f_status error
                f_evidence command "apk version" "it failed, or a package index is missing"
                warn "Could not check for package updates: apk version failed"
                remedy "apk update"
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
