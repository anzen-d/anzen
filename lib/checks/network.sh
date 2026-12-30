#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/network.sh — Firewall and open ports

_port_name() {
    case $1 in
        21) echo "FTP" ;;     22) echo "SSH" ;;       23) echo "Telnet" ;;
        25) echo "SMTP" ;;    53) echo "DNS" ;;        80) echo "HTTP" ;;
        110) echo "POP3" ;;   111) echo "RPC" ;;       139) echo "NetBIOS" ;;
        143) echo "IMAP" ;;   443) echo "HTTPS" ;;     445) echo "SMB" ;;
        873) echo "rsync" ;;  3306) echo "MySQL" ;;    3389) echo "RDP" ;;
        5432) echo "PostgreSQL" ;; 5900) echo "VNC" ;; 6379) echo "Redis" ;;
        8080) echo "HTTP-alt" ;; 9200) echo "Elasticsearch" ;; 27017) echo "MongoDB" ;;
        512) echo "rexec" ;;  513) echo "rlogin" ;;    514) echo "rsh" ;;
        5984) echo "CouchDB" ;; 11211) echo "Memcached" ;;
        *) echo "" ;;
    esac
}

# Port sshd listens on, for firewall remedies: the rule that keeps SSH open
# must be in place before the firewall starts dropping
_fw_ssh_port() {
    local p
    p=$(_priv sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
    case "$p" in ''|*[!0-9]*) p=22 ;; esac
    echo "$p"
}

# _nft_filters — reads "nft list ruleset"; true if the input hook drops by
# policy, or by a rule in its chain or a chain it jumps to. Debian ships an empty
# input chain that accepts, and Docker adds only its own chains: no firewall.
# A rule on "saddr" is a ban list such as that of fail2ban, not a firewall
_nft_filters() {
    awk '{ gsub(/comment "[^"]*"/, "") }
         $1 == "table" { t = $2 " " $3 }
         $1 == "chain" { c = t " " $2; next }
         /hook input/  { todo[++n] = c; if (/policy drop/) hit = 1 }
         c == ""       { next }
         tolower($0) ~ /(^|[^a-z_-])(drop|reject)([^a-z_-]|$)/ && !/saddr|policy/ { drops[c] = 1 }
         { l = $0
           while (match(l, /(jump|goto) [^ ,}]+/)) {
               to[c] = to[c] "\n" t " " substr(l, RSTART + 5, RLENGTH - 5); l = substr(l, RSTART + RLENGTH) } }
         END { for (i = 1; i <= n; i++) {
                   if (todo[i] in seen) continue
                   seen[todo[i]] = 1; if (todo[i] in drops) hit = 1
                   m = split(to[todo[i]], a, "\n"); for (j = 2; j <= m; j++) todo[++n] = a[j] }
               exit !hit }'
}

# _net_listeners PORT — the addresses PORT listens on, as evidence
_net_listeners() { echo "listening on $(_svc_listen_addrs "$1" | tr '\n' ' ')"; }

run_network_check() {
    section "Firewall"

    local fw_active=false ssh_port
    ssh_port=$(_fw_ssh_port)

    if command -v ufw &>/dev/null; then
        UFW_STATUS=$(_priv ufw status 2>/dev/null | head -1)
        # -w: "inactive" contains "active"
        if grep -qw "active" <<< "$UFW_STATUS"; then
            f_evidence command "ufw status" "$UFW_STATUS"
            ok "UFW firewall is active"
            fw_active=true
        else
            if [ -n "$UFW_STATUS" ]; then f_evidence command "ufw status" "$UFW_STATUS"
            else f_status error; f_evidence command "ufw status" "no answer"; fi
            fail "UFW installed but INACTIVE"
            remedy "ufw allow $ssh_port/tcp && ufw enable  # the allow rule keeps SSH reachable"
        fi
    fi

    if command -v firewall-cmd &>/dev/null; then
        if systemctl is-active --quiet firewalld 2>/dev/null; then
            f_evidence command "systemctl is-active firewalld" "active"
            ok "firewalld is active"
            fw_active=true
        else
            f_evidence command "systemctl is-active firewalld" "not active"
            warn "firewalld installed but not running"
            remedy "firewall-offline-cmd --add-port=$ssh_port/tcp && systemctl enable --now firewalld  # the rule keeps SSH reachable; open what else clients use first"
        fi
    fi

    if command -v nft &>/dev/null; then
        local ruleset
        ruleset=$(_priv nft list ruleset 2>/dev/null)
        NFT_RULES=$(grep -c "chain\|rule" <<< "$ruleset" || true)
        if [ "$NFT_RULES" -gt 0 ] && _nft_filters <<< "$ruleset"; then
            f_evidence command "nft list ruleset" "$NFT_RULES lines with a chain or rule"
            ok "nftables active ($NFT_RULES rules/chains)"
            fw_active=true
        fi
    fi

    if ! $fw_active && command -v iptables &>/dev/null; then
        local chain
        chain=$(_priv iptables -L INPUT -n 2>/dev/null)
        RULES=$(grep -c "^ACCEPT\|^DROP\|^REJECT" <<< "$chain" || true)
        # Rules that only accept, with the policy ACCEPT, keep nothing out
        if grep -q '^Chain INPUT (policy DROP' <<< "$chain" \
           || { [ "$((10#$RULES))" -gt 2 ] && grep -q '^DROP\|^REJECT' <<< "$chain"; }; then
            f_evidence command "iptables -L INPUT -n" "$RULES rules"
            ok "iptables INPUT has $RULES rules"
            fw_active=true
        else
            f_evidence command "iptables -L INPUT -n" "$RULES rules"
            warn "iptables present but INPUT chain appears default-ACCEPT"
            remedy "iptables -A INPUT -i lo -j ACCEPT && iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT && iptables -A INPUT -p tcp --dport $ssh_port -j ACCEPT && iptables -P INPUT DROP  # allow rules first, drop policy last. A reboot drops them: save them with iptables-persistent or the iptables service of your system"
        fi
    fi

    if ! $fw_active; then
        fail "No active firewall detected (checked: ufw, firewalld, nftables, iptables)"
        local fw_on="ufw allow $ssh_port/tcp && ufw enable"
        [ "${PKG_MGR:-apt}" = apt ] || fw_on="firewall-offline-cmd --add-port=$ssh_port/tcp && systemctl enable --now firewalld"
        remedy "$(_pkg_install ufw firewalld "$fw_on")"
    fi

    section "Open Ports & Services"

    # An empty answer must not read as "no open ports"
    local listening
    if ! listening=$(ss -tlnp 2>/dev/null); then
        f_status error
        f_evidence command "ss -tlnp" "ss is missing or failed"
        warn "Could not list the listening services: ss failed"
        return 0
    fi
    listening=$(awk '$1 == "LISTEN" && $4 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/ { print $4 }' <<< "$listening")
    PUBLIC_COUNT=$(grep -c "." <<< "$listening" || true)
    if [ "$((10#$PUBLIC_COUNT))" -ge 30 ]; then
        f_evidence command "ss -tlnp" "$PUBLIC_COUNT listeners not on loopback"
        warn "Large number of public listening ports: $PUBLIC_COUNT"
    else
        info "Public listening ports: $PUBLIC_COUNT"
    fi

    local port svc
    for port in 21 23 512 513 514 3306 3389 5900 5984 6379 9200 11211 27017; do
        svc=$(_port_name "$port")
        if _svc_public_tcp "$port"; then
            # HTTP datastores are recognisable: another app on the port is not one
            if ! _is_risky_service "$port"; then
                f_resource port "$port/tcp"
                f_evidence command "ss -tln" "$(_net_listeners "$port")"
                warn "Port ${port} open publicly (usual $svc port, but another service answers)"
                continue
            fi
            f_resource port "$port/tcp"
            f_evidence command "ss -tln" "$(_net_listeners "$port")"
            fail "High-risk port open publicly: ${port}/$svc"
            remedy "ufw deny $port  # or: systemctl stop ${svc,}"
        fi
    done

    info "Public listening ports:"
    while read -r addr; do
        [ -n "$addr" ] || continue
        port=$(echo "$addr" | rev | cut -d: -f1 | rev | tr -d '"]')
        name=$(_port_name "$port")
        [ -n "$name" ] && info "  :$port  ($name)" || info "  :$port"
    done < <(sort -t: -k2 -n <<< "$listening" | uniq)

    if _svc_public_tcp 111; then
        f_resource port "111/tcp"
        f_evidence command "ss -tln" "$(_net_listeners 111)"
        warn "RPC portmapper (111) exposed — disable if NFS not needed"
        if [ -n "$(findmnt -rn -t nfs,nfs4 -o TARGET 2>/dev/null)" ]; then
            remedy "# NFS is mounted here and NFSv3 needs rpcbind: keep it, and allow port 111 only from the NFS server in the firewall"
        else
            # The socket unit starts rpcbind again, so both have to go
            remedy "systemctl disable --now rpcbind.socket rpcbind.service && ufw deny 111"
        fi
    fi
}
