#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/lxd.sh — LXD and legacy LXC checks

_lxd_checks() {
    local containers
    if ! containers=$(lxc list --format csv -c ns 2>/dev/null); then
        f_status error
        warn "[lxd] Could not list the containers: lxc list failed"
        return
    fi
    containers=$(grep "RUNNING" <<< "$containers" | cut -d, -f1)
    [ -z "$containers" ] && { info "[lxd] No running containers"; return; }

    while IFS= read -r cname; do
        [ -z "$cname" ] && continue

        local priv
        priv=$(lxc config get "$cname" security.privileged 2>/dev/null)
        [ "$priv" = "true" ] && {
            f_resource container "$cname"
            f_evidence command "lxc config get $cname security.privileged" "$priv"
            fail "[lxd] Privileged container: $cname"
            remedy "lxc config set $(_q "$cname") security.privileged false  # counts from the next start of the container; test it on a copy first (lxc copy)"; }

        local nesting
        nesting=$(lxc config get "$cname" security.nesting 2>/dev/null)
        [ "$nesting" = "true" ] && {
            f_resource container "$cname"
            f_evidence command "lxc config get $cname security.nesting" "$nesting"
            warn "[lxd] Nesting enabled: $cname"
            remedy "lxc config set $(_q "$cname") security.nesting false  # Docker or LXD inside the container needs it"; }

        local idmap
        idmap=$(lxc config get "$cname" raw.idmap 2>/dev/null)
        [ -n "$idmap" ] && info "[lxd] Custom idmap on $cname: $idmap"

    done <<< "$containers"
}

_lxc_checks() {
    local containers
    containers=$(lxc-ls --running 2>/dev/null)
    [ -z "$containers" ] && { info "[lxc] No running containers"; return; }

    for cname in $containers; do
        local cfg="/var/lib/lxc/$cname/config"
        if [ -f "$cfg" ]; then
            if grep -q "lxc.apparmor.profile\|lxc.aa_profile" "$cfg" 2>/dev/null; then
                f_resource container "$cname"
                f_evidence file "$cfg" "lxc.apparmor.profile is set"
                ok "[lxc] AppArmor profile set: $cname"
            else
                f_resource container "$cname"
                [ -r "$cfg" ] || f_status error
                f_evidence file "$cfg" "lxc.apparmor.profile not found"
                warn "[lxc] No AppArmor profile: $cname"
                remedy "# Add 'lxc.apparmor.profile = generated' to $cfg"
            fi

            if grep -q "lxc.idmap\|lxc.id_map" "$cfg" 2>/dev/null; then
                f_resource container "$cname"
                f_evidence file "$cfg" "lxc.idmap is set"
                ok "[lxc] UID/GID mapping configured: $cname"
            else
                f_resource container "$cname"
                [ -r "$cfg" ] || f_status error
                f_evidence file "$cfg" "lxc.idmap not found"
                warn "[lxc] No UID/GID mapping (unprivileged): $cname"
                remedy "# Make a new unprivileged container and move the data. lxc.idmap lines added to $cfg do not change who owns the files of this one, so it would not start or work"
            fi
        fi
    done
}
