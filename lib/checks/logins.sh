#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/logins.sh — Cron jobs and login history

run_logins_check() {
    section "Cron Jobs"

    ROOT_CRON=$(_priv crontab -l 2>/dev/null | grep -vE "^\s*(#|$)" || true)
    if [ "$(_priv id -u 2>/dev/null)" != 0 ]; then
        # crontab -l gave the crontab of this user
        f_status error
        info "Root crontab not checked: root rights are needed"
    elif [ -n "$ROOT_CRON" ]; then
        warn "Root crontab has active entries — review for unexpected jobs"
        while IFS= read -r line; do info "  $line"; done <<< "$ROOT_CRON"
    else
        ok "Root crontab is empty"
    fi

    for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] || continue
        for f in "$d"/*; do
            [ -f "$f" ] || continue
            PERM_OCT=$(stat -c "%a" "$f" 2>/dev/null)
            if [ $((8#${PERM_OCT:-0} & 022)) -ne 0 ] 2>/dev/null; then
                warn "Cron file writable by group/other: $f ($PERM_OCT)"
                remedy "chmod go-w $(_q "$f")"
            fi
        done
    done

    CRON_USERS=$(ls /var/spool/cron/crontabs/ 2>/dev/null | tr '\n' ' ')
    [ -n "$CRON_USERS" ] && info "Users with crontabs: $CRON_USERS"

    section "Recent Logins"

    info "Last 10 successful logins:"
    last -n 10 2>/dev/null | grep -v "^wtmp\|^$" | while IFS= read -r line; do
        info "  $line"
    done

    # Failed logins with threshold-based severity
    FAIL_COUNT=0
    local btmp journal readable=false
    if btmp=$(LC_ALL=C _priv lastb 2>/dev/null); then
        readable=true
        FAIL_COUNT=$(grep -vc "^btmp\|^$" <<< "$btmp" || true)
    fi
    # Without root rights the journal leaves out the messages of sshd, with status 0
    if [ "$FAIL_COUNT" -eq 0 ] && [ "$(_priv id -u 2>/dev/null)" = 0 ] \
        && journal=$(_priv journalctl -u ssh -u sshd --since "24 hours ago" 2>/dev/null); then
        readable=true
        FAIL_COUNT=$(grep -cE "Failed password|Invalid user" <<< "$journal" || true)
    fi

    if [ "$FAIL_COUNT" -ge "${FAIL_LOGIN_WARN:-50}" ]; then
        fail "Failed login attempts: $FAIL_COUNT — possible brute-force"
        remedy "# Install fail2ban: apt-get install -y fail2ban && systemctl enable --now fail2ban"
    elif [ "$FAIL_COUNT" -ge "${FAIL_LOGIN_OK:-10}" ]; then
        warn "Failed login attempts: $FAIL_COUNT — monitor closely"
    elif [ "$FAIL_COUNT" -gt 0 ]; then
        ok "Failed login attempts: $FAIL_COUNT (low)"
    elif ! $readable; then
        f_status error
        info "Failed login attempts not counted: neither lastb nor the journal can be read"
    else
        ok "No failed login attempts found"
    fi

    if [ "$FAIL_COUNT" -gt 0 ]; then
        LC_ALL=C _priv lastb -n 10 2>/dev/null | grep -v "^btmp\|^$" | while IFS= read -r line; do
            info "  $line"
        done
    fi

    section "Account Expiry"

    # From the file: BusyBox has no chage, and its output is translated. "Never"
    # as in chage: no last change, or a maximum age that is empty or 10000 and more
    local no_expiry="" shadow
    shadow=$(_priv cat "${ANZEN_ETC:-/etc}/shadow" 2>/dev/null)
    no_expiry=$({ sed 's/^/s:/' <<< "$shadow"; sed 's/^/p:/' "${ANZEN_ETC:-/etc}/passwd"; } | awk -F: '
        $1 == "s" { never[$2] = ($4 == "" || $6 == "" || $6 < 0 || $6 >= 10000); next }
        $4 ~ /^[0-9]+$/ && $4 >= 1000 && $8 !~ /(nologin|false|halt|sync|shutdown)$/ && never[$2] { printf " %s", $2 }')

    if [ -z "$shadow" ]; then
        f_status error
        info "Accounts with password that never expires: not checked, /etc/shadow is not readable"
        return
    fi
    if [ -n "$no_expiry" ]; then
        warn "Accounts with password that never expires:$no_expiry"
        remedy "# For each account: chage -M 90 -W 14 <username>. A password older than 90 days must then be changed at the next login, so tell the user first"
    else
        ok "All human accounts have password expiry configured"
    fi
}
