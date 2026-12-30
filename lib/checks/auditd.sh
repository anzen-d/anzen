#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/auditd.sh — Audit daemon, NTP time sync, TCP wrappers, rootkit scanners

# _in_container — true in a container: the clock is the clock of the host
_in_container() {
    [ -f /.dockerenv ] || [ -f /run/.containerenv ] || systemd-detect-virt -cq 2>/dev/null
}

run_auditd_check() {
    section "Audit Daemon"

    if command -v auditctl &>/dev/null || systemctl list-unit-files auditd.service &>/dev/null 2>&1; then
        local status
        status=$(_svc_state auditd || true)
        if [ "$status" = "active" ]; then
            f_evidence command "systemctl is-active auditd" "$status"
            ok "auditd is running"
            local rule_count rules rules_ok=true
            rules=$(_priv auditctl -l 2>/dev/null) || rules_ok=false
            rule_count=$(echo "$rules" | grep -cve "^\s*$\|^No rules\|^-e" || true)
            if [ "$((10#$rule_count))" -gt 0 ]; then
                f_evidence command "auditctl -l" "$rule_count rules"
                ok "Audit rules loaded: $rule_count"
            else
                $rules_ok || f_status error
                f_evidence command "auditctl -l" "$($rules_ok && echo "no rules" || echo "exit status not 0")"
                warn "auditd running but no rules loaded"
                remedy "# Install a ruleset: apt-get install -y auditd audispd-plugins, or cp /usr/share/doc/auditd/examples/rules/30-stig.rules /etc/audit/rules.d/, then augenrules --load"
            fi
        else
            f_evidence command "systemctl is-active auditd" "$status"
            warn "auditd installed but not running"
            remedy "systemctl enable --now auditd"
        fi
    else
        warn "auditd not installed"
        remedy "$(_pkg_install "auditd audispd-plugins" audit "systemctl enable --now auditd")"
    fi

    section "Time Synchronization"

    local ntp_found=false unit=chronyd
    # On Debian and Ubuntu chronyd is an alias, which systemctl enable refuses
    [ "${PKG_MGR:-apt}" != apt ] || unit=chrony

    if _svc_state systemd-timesyncd >/dev/null; then
        local sync_info
        sync_info=$(timedatectl 2>/dev/null | grep -E "synchronized|NTP" | head -2 | sed 's/^ *//' | tr '\n' ' ' | xargs)
        ok "systemd-timesyncd active — $sync_info"
        ntp_found=true
    fi

    if command -v chronyc &>/dev/null; then
        if _svc_state chronyd chrony >/dev/null; then
            local tracking
            tracking=$(chronyc tracking 2>/dev/null | grep "System time" | head -1 | xargs || true)
            ok "chronyd active${tracking:+ — $tracking}"
            ntp_found=true
        else
            warn "chrony installed but not running"
            remedy "systemctl enable --now $unit"
        fi
    fi

    if ! $ntp_found; then
        # Without ntpq too: OpenNTPD and the ntpd of BusyBox (Alpine) do not have it
        if _svc_state ntp ntpd ntpsec openntpd >/dev/null; then
            ok "ntpd active"; ntp_found=true
        elif command -v ntpq &>/dev/null; then
            warn "ntpd installed but not running"
            remedy "systemctl enable --now ntp"
        fi
    fi

    if ! $ntp_found && _in_container; then
        info "Time service not checked: a container uses the clock of its host"
    elif ! $ntp_found; then
        fail "No NTP service — clock drift corrupts log timestamps"
        remedy "$(_pkg_install chrony chrony "systemctl enable --now $unit")"
    fi

    section "TCP Wrappers"

    if [ -f /etc/hosts.deny ]; then
        local deny_count
        deny_count=$(grep -cvE "^\s*(#|$)" /etc/hosts.deny 2>/dev/null | tr -d '[:space:]' || true)
        if [ "${deny_count:-0}" -gt 0 ] 2>/dev/null; then
            f_evidence file /etc/hosts.deny "$deny_count rules"
            ok "/etc/hosts.deny: $deny_count rule(s)"
        else
            warn "/etc/hosts.deny exists but empty — no deny rules"
            remedy "echo 'ALL: ALL' >> /etc/hosts.deny  # first allow your own network in /etc/hosts.allow, for example sshd: 192.0.2.0/255.255.255.0"
        fi
    else
        info "/etc/hosts.deny not present (acceptable if firewall is active)"
    fi

    if [ -f /etc/hosts.allow ]; then
        local allow_count
        allow_count=$(grep -cvE "^\s*(#|$)" /etc/hosts.allow 2>/dev/null | tr -d '[:space:]' || true)
        info "/etc/hosts.allow: $allow_count rule(s)"
    fi

    section "Rootkit Scanners"

    local scanner_found=false

    if command -v rkhunter &>/dev/null; then
        local rk_log
        rk_log=$(find /var/log -name "rkhunter.log" 2>/dev/null | head -1)
        if [ -n "$rk_log" ]; then
            local last_run
            last_run=$(stat -c "%y" "$rk_log" 2>/dev/null | cut -d. -f1)
            f_evidence file "$rk_log" "last written $last_run"
            ok "rkhunter installed (last log: $last_run)"
        else
            warn "rkhunter installed but never run"
            remedy "rkhunter --update && rkhunter --check --skip-keypress"
        fi
        scanner_found=true
    fi

    if command -v chkrootkit &>/dev/null; then
        ok "chkrootkit installed"
        scanner_found=true
    fi

    if ! $scanner_found; then
        warn "No rootkit scanner installed"
        remedy "$(_pkg_install rkhunter rkhunter "rkhunter --update && rkhunter --check --skip-keypress")  # on RHEL and its rebuilds the package is in EPEL"
    fi
}
