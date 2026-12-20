#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# plugins/proxmox.sh — Proxmox VE node: logins, API tokens, firewall, backups
#
# Runs on a Proxmox VE node and reads the local API with pvesh (as root), so
# it needs no API token and makes no network connection. JSON is parsed with
# Perl's JSON::PP, which every Proxmox VE node has.
#
# No settings: on a host without pvesh it prints one INFO line.
#
# Checks:
#   - users of the pam and pve realms without a second factor (OpenID users
#     log in through their identity provider and are skipped)
#   - API tokens with privilege separation off
#   - datacenter firewall off (it is off after installation)
#   - guests that no backup job covers
#   - privileged LXC containers on this node
#   - web interface open to every address (no ALLOW_FROM, firewall off)
#   - warnings of the APT repository check, enterprise repository without a
#     subscription

# _pve_get PATH [ARGS] — JSON from the local Proxmox VE API
_pve_get() { _priv pvesh get "$@" --output-format json 2>/dev/null || true; }

# _pve_tsv PERL — decode JSON from stdin into $d, then run PERL (prints lines).
# No or broken JSON prints nothing and still succeeds, so a missing answer
# reads as an empty list.
_pve_tsv() {
    perl -MJSON::PP -e 'local $/; my $d = eval { JSON::PP->new->decode(<STDIN>) }; exit 0 unless defined $d; '"$1"
}

run_proxmox_check() {
    section "Proxmox VE"

    if ! command -v pvesh >/dev/null 2>&1; then
        info "pvesh not found — not a Proxmox VE node, nothing to check"
        return
    fi

    local users
    users=$(_pve_get /access/users --full 1)
    if [ "$(echo "$users" | _pve_tsv 'print "ok"')" != ok ]; then
        warn "Cannot read the Proxmox VE API with pvesh — run anzen as root"
        return
    fi

    # ── Second factor ────────────────────────────────────────────────────
    # A user is covered by an enabled TOTP, WebAuthn, U2F or YubiKey entry, or
    # by a realm that requires TFA (realm option "tfa"). Recovery keys alone
    # are no second factor.
    local tfa_users uid enable rtype realm missing=0
    tfa_users=$(_pve_get /access/tfa | _pve_tsv '
        for my $u (@$d) {
            print "$u->{userid}\n" if grep { ($_->{enable} // 1) && ($_->{type} // "") ne "recovery" } @{ $u->{entries} || [] };
        }')
    local -A realm_tfa=()
    while IFS=$'\t' read -r uid enable rtype; do
        [ -n "$uid" ] && [ "$enable" = 1 ] || continue
        [ "$rtype" = openid ] && continue
        grep -qxF -- "$uid" <<< "$tfa_users" && continue
        realm=${uid##*@}
        if [ -z "${realm_tfa[$realm]:-}" ]; then
            realm_tfa[$realm]=$(_pve_get "/access/domains/$realm" | _pve_tsv 'print(($d->{tfa} // "") ne "" ? "yes" : "no")')
        fi
        [ "${realm_tfa[$realm]}" = yes ] && continue
        missing=$((missing + 1))
        warn "Proxmox VE user $uid has no second factor (TOTP, WebAuthn or YubiKey)"
        remedy "# log in as $uid → Datacenter → Permissions → Two Factor → Add (TOTP or WebAuthn), and keep recovery keys"
    done < <(echo "$users" | _pve_tsv 'print join("\t", $_->{userid} // "", $_->{enable} // 1, $_->{"realm-type"} // ""), "\n" for @$d')
    [ "$missing" -eq 0 ] && ok "Every Proxmox VE password login has a second factor"

    # ── API tokens ───────────────────────────────────────────────────────
    local tok privsep
    while IFS=$'\t' read -r tok privsep; do
        [ -n "$tok" ] || continue
        if [ "$privsep" = 0 ]; then
            warn "Proxmox VE API token $tok has all privileges of its user (privilege separation off)"
            remedy "# create a token with privilege separation and only the ACLs it needs, move the client to it, then delete $tok"
        fi
    done < <(echo "$users" | _pve_tsv '
        for my $u (@$d) { for my $t (@{ $u->{tokens} || [] }) { print "$u->{userid}!$t->{tokenid}\t", ($t->{privsep} // 1), "\n" } }')

    # ── Firewall ─────────────────────────────────────────────────────────
    local fw
    fw=$(_pve_get /cluster/firewall/options | _pve_tsv 'print $d->{enable} // 0')
    if [ "$fw" = 1 ]; then
        ok "Proxmox VE datacenter firewall is on"
    else
        warn "Proxmox VE datacenter firewall is off"
        remedy "# Datacenter → Firewall: first add rules that allow ports 8006 and 22 from your admin network, then Options → Firewall: Yes"
    fi

    # Web interface: pveproxy limits clients with ALLOW_FROM / DENY_FROM in
    # /etc/default/pveproxy; without them and without the firewall, every
    # address that reaches the node reaches the login page.
    local defaults="${ANZEN_PVEPROXY_DEFAULTS:-/etc/default/pveproxy}"
    if [ "$fw" != 1 ] && ! _priv grep -qE '^[[:space:]]*(ALLOW_FROM|DENY_FROM)=' "$defaults" 2>/dev/null \
        && _svc_listen_addrs 8006 | grep -qxE '0\.0\.0\.0|\*|::'; then
        warn "Proxmox VE web interface (port 8006) accepts every client address: no ALLOW_FROM and the firewall is off"
        remedy "# set ALLOW_FROM=\"your admin network\", DENY_FROM=\"all\", POLICY=\"allow\" in $defaults, then systemctl restart pveproxy (from the console)"
    fi

    # ── Backups ──────────────────────────────────────────────────────────
    local vmid type name unbacked=0
    while IFS=$'\t' read -r vmid type name; do
        [ -n "$vmid" ] || continue
        unbacked=$((unbacked + 1))
        warn "Proxmox VE guest $vmid ($type) is in no backup job"
        remedy "# Datacenter → Backup: add guest $vmid${name:+ ($name)} to a job, or accept this finding for a guest you do not need back"
    done < <(_pve_get /cluster/backup-info/not-backed-up | _pve_tsv 'print join("\t", $_->{vmid} // "", $_->{type} // "", $_->{name} // ""), "\n" for @$d')
    [ "$unbacked" -eq 0 ] && ok "Every Proxmox VE guest is in a backup job"

    # ── This node: containers and repositories ───────────────────────────
    local node
    node=$(_pve_get /cluster/status | _pve_tsv 'for (@$d) { print "$_->{name}\n" if ($_->{type} // "") eq "node" && $_->{local} }' | head -1)
    [ -n "$node" ] || return 0

    local unpriv
    while IFS=$'\t' read -r vmid name; do
        [ -n "$vmid" ] || continue
        unpriv=$(_pve_get "/nodes/$node/lxc/$vmid/config" | _pve_tsv 'print $d->{unprivileged} // 0')
        if [ "$unpriv" != 1 ]; then
            warn "Proxmox VE container $vmid is privileged: root in it is root on the host"
            remedy "# back it up, then pct restore NEWID BACKUP --unprivileged 1 for ${name:-container $vmid}; file ownership and bind mounts change"
        fi
    done < <(_pve_get "/nodes/$node/lxc" | _pve_tsv 'print join("\t", $_->{vmid} // "", $_->{name} // ""), "\n" for @$d')

    local repos sub path msg enterprise
    repos=$(_pve_get "/nodes/$node/apt/repositories")
    while IFS=$'\t' read -r path msg; do
        [ -n "$msg" ] || continue
        warn "APT repository $path: $msg"
        remedy "# Node → Updates → Repositories shows the entry; fix or disable it in $path"
    done < <(echo "$repos" | _pve_tsv '
        # warnings about entries that are commented out (Enabled 0) are noise
        my %on;
        for my $f (@{ $d->{files} || [] }) {
            my $i = 0;
            for my $r (@{ $f->{repositories} || [] }) { $on{"$f->{path}\t$i"} = 1 if $r->{Enabled}; $i++ }
        }
        for (@{ $d->{infos} || [] }) {
            next unless ($_->{kind} // "") eq "warning" && $on{"$_->{path}\t" . ($_->{index} // 0)};
            print "$_->{path}\t$_->{message}\n";
        }')

    enterprise=$(echo "$repos" | _pve_tsv 'print "$_->{name}\n" for grep { ($_->{handle} // "") =~ /enterprise$/ && ($_->{status} // 0) == 1 } @{ $d->{"standard-repos"} || [] }')
    if [ -n "$enterprise" ]; then
        sub=$(_pve_get "/nodes/$node/subscription" | _pve_tsv 'print lc($d->{status} // "")')
        if [ "$sub" != active ]; then
            while IFS= read -r name; do
                warn "Proxmox VE $name repository is on without an active subscription: updates from it fail"
                remedy "# Node → Updates → Repositories: disable $name and add the matching No-Subscription repository"
            done <<< "$enterprise"
        fi
    fi
}
