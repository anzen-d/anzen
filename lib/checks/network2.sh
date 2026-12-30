#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/network2.sh — Advanced network security checks

# _net2_seen KEY VALUE — resource and evidence of a finding about a sysctl
_net2_seen() { f_resource sysctl "$1"; f_evidence command "sysctl -n $1" "${2:-not readable}"; }

# _net2_conf KEY — "INTERFACE VALUE" of net.ipv4.conf.*.KEY for each real
# interface: the kernel combines it with the value of "all"
_net2_conf() {
    local f i
    for f in "${ANZEN_PROC:-/proc}"/sys/net/ipv4/conf/*/"$1"; do
        [ -r "$f" ] || continue
        i=${f%/*}; i=${i##*/}
        case $i in all|default|lo) ;; *) echo "$i $(cat "$f")" ;; esac
    done
}

run_network2_check() {
    section "Network (Advanced)"

    # An empty answer of ip or ss must not read as "nothing found"
    local links links_ok=true
    links=$(ip -o link show 2>/dev/null) || links_ok=false
    if ! $links_ok; then
        f_status error
        f_evidence command "ip -o link show" "ip is missing or failed"
        warn "Could not list the network interfaces: ip link show failed"
    fi

    # Promiscuous mode NICs
    local promisc_found=0
    while IFS= read -r iface; do
        # "eth0@if3" is eth0: with the peer in the name, ip finds no interface
        iface="${iface%%:*}"; iface="${iface%%@*}"
        [ -n "$iface" ] || continue
        FLAGS=$(ip link show "$iface" 2>/dev/null | grep -o 'PROMISC')
        if [ -n "$FLAGS" ]; then
            f_resource interface "$iface"
            f_evidence command "ip link show $iface" "flag $FLAGS"
            fail "Interface in promiscuous mode: $iface"
            remedy "ip link set $(_q "$iface") promisc off"
            promisc_found=$((promisc_found+1))
        fi
    done < <(awk '{print $2}' <<< "$links")
    $links_ok && [ "$promisc_found" -eq 0 ] && ok "No NICs in promiscuous mode"

    # IPv6 privacy extensions
    if [ -d /proc/sys/net/ipv6 ]; then
        local ipv6_priv
        ipv6_priv=$(_sysctl net.ipv6.conf.all.use_tempaddr 2>/dev/null)
        if [ "${ipv6_priv:-0}" -lt 2 ]; then
            _net2_seen net.ipv6.conf.all.use_tempaddr "$ipv6_priv"
            warn "IPv6 privacy extensions not enabled (use_tempaddr=$ipv6_priv)"
            remedy "sysctl -w net.ipv6.conf.all.use_tempaddr=2 && echo 'net.ipv6.conf.all.use_tempaddr=2' >> /etc/sysctl.d/99-anzen-hardening.conf"
        else
            _net2_seen net.ipv6.conf.all.use_tempaddr "$ipv6_priv"
            ok "IPv6 privacy extensions enabled"
        fi
    else
        info "IPv6 not available"
    fi

    # Tunnel/VPN interfaces (informational)
    local tunnels
    tunnels=$(awk '{print $2}' <<< "$links" | tr -d ':' \
        | grep -E '^(tun|tap|wg|vpn|ipsec|gre|vxlan|sit)' || true)
    if [ -n "$tunnels" ]; then
        while IFS= read -r t; do
            info "Tunnel/VPN interface detected: $t"
        done <<< "$tunnels"
    elif $links_ok; then
        ok "No tunnel interfaces detected"
    fi

    # IP forwarding
    local ip_fwd
    ip_fwd=$(_sysctl net.ipv4.ip_forward 2>/dev/null)
    if [ -z "$ip_fwd" ]; then
        f_status error
        _net2_seen net.ipv4.ip_forward ""
        warn "Could not read net.ipv4.ip_forward"
    elif [ "$ip_fwd" -eq 1 ]; then
        _net2_seen net.ipv4.ip_forward "$ip_fwd"
        warn "IPv4 forwarding enabled (net.ipv4.ip_forward=1)"
        remedy "sysctl -w net.ipv4.ip_forward=0 && echo 'net.ipv4.ip_forward=0' >> /etc/sysctl.d/99-anzen-hardening.conf  # not on a router, a VPN server or a host with containers"
    else
        _net2_seen net.ipv4.ip_forward "$ip_fwd"
        ok "IPv4 forwarding disabled"
    fi

    # Source routing
    local src_rt
    src_rt=$(_sysctl net.ipv4.conf.all.accept_source_route 2>/dev/null)
    if [ "${src_rt:-1}" -ne 0 ]; then
        _net2_seen net.ipv4.conf.all.accept_source_route "$src_rt"
        fail "IPv4 source routing accepted"
        remedy "sysctl -w net.ipv4.conf.all.accept_source_route=0 && echo 'net.ipv4.conf.all.accept_source_route=0' >> /etc/sysctl.d/99-anzen-hardening.conf"
    else
        _net2_seen net.ipv4.conf.all.accept_source_route "$src_rt"
        ok "IPv4 source routing disabled"
    fi

    # ICMP redirect acceptance
    local icmp_redir redir_if
    icmp_redir=$(_sysctl net.ipv4.conf.all.accept_redirects 2>/dev/null)
    if [ "${icmp_redir:-1}" -ne 0 ]; then
        _net2_seen net.ipv4.conf.all.accept_redirects "$icmp_redir"
        warn "ICMP redirects accepted"
        remedy "sysctl -w net.ipv4.conf.all.accept_redirects=0 && echo 'net.ipv4.conf.all.accept_redirects=0' >> /etc/sysctl.d/99-anzen-hardening.conf"
    elif redir_if=$(_net2_conf accept_redirects | awk '$2 != 0 { print $1 }' | while read -r i; do
                        [ "$(cat "${ANZEN_PROC:-/proc}/sys/net/ipv4/conf/$i/forwarding" 2>/dev/null)" = 1 ] || echo "$i"
                    done | head -1); [ -n "$redir_if" ]; then
        # An interface that does not forward accepts them with "all" at 0 as well
        f_resource interface "$redir_if"
        f_evidence command "sysctl -n net.ipv4.conf.$redir_if.accept_redirects" "not 0, with forwarding off"
        warn "ICMP redirects accepted"
        remedy "echo 0 | tee /proc/sys/net/ipv4/conf/*/accept_redirects >/dev/null && echo 'net.ipv4.conf.all.accept_redirects=0' >> /etc/sysctl.d/99-anzen-hardening.conf && echo 'net.ipv4.conf.default.accept_redirects=0' >> /etc/sysctl.d/99-anzen-hardening.conf"
    else
        _net2_seen net.ipv4.conf.all.accept_redirects "$icmp_redir"
        ok "ICMP redirects disabled"
    fi

    # Reverse path filtering
    local rp_filter
    rp_filter=$(_sysctl net.ipv4.conf.all.rp_filter 2>/dev/null)
    # The higher of "all" and the interface counts, and systemd sets only the
    # interfaces: with "all" at 0 the lowest of them is the answer
    [ "${rp_filter:-0}" -ne 0 ] || rp_filter=$(_net2_conf rp_filter | awk '{ print $2 }' | sort -n | head -1)
    rp_filter=${rp_filter:-0}
    if [ "${rp_filter:-0}" -eq 0 ]; then
        _net2_seen net.ipv4.conf.all.rp_filter "$rp_filter"
        warn "Reverse path filtering disabled"
        remedy "sysctl -w net.ipv4.conf.all.rp_filter=1 && echo 'net.ipv4.conf.all.rp_filter=1' >> /etc/sysctl.d/99-anzen-hardening.conf  # use 2 (loose) when traffic can come and go on different interfaces"
    else
        _net2_seen net.ipv4.conf.all.rp_filter "$rp_filter"
        ok "Reverse path filtering enabled (rp_filter=$rp_filter)"
    fi

    # SYN cookies
    local syn_cookies
    syn_cookies=$(_sysctl net.ipv4.tcp_syncookies 2>/dev/null)
    # 2 sends them always, 1 when the queue is full
    if [ "${syn_cookies:-0}" -eq 0 ]; then
        _net2_seen net.ipv4.tcp_syncookies "$syn_cookies"
        fail "SYN cookies not enabled"
        remedy "sysctl -w net.ipv4.tcp_syncookies=1 && echo 'net.ipv4.tcp_syncookies=1' >> /etc/sysctl.d/99-anzen-hardening.conf"
    else
        _net2_seen net.ipv4.tcp_syncookies "$syn_cookies"
        ok "SYN cookies enabled"
    fi

    # Open ports listening on all interfaces (0.0.0.0 / ::)
    local open_all listeners
    if ! listeners=$(ss -tlnp 2>/dev/null); then
        f_status error
        f_evidence command "ss -tlnp" "ss is missing or failed"
        warn "Could not list the listening services: ss failed"
        return 0
    fi
    # "[::]:PORT" only when no IPv4 line says the same port already
    open_all=$(awk 'NR>1 && ($4 ~ /^0\.0\.0\.0:/ || $4 ~ /^\*:/ || $4 ~ /^:::/) { print $4; p = $4; sub(/.*:/, "", p); v4[p] = 1 }
                    NR>1 && $4 ~ /^\[::\]:/ { p = $4; sub(/.*:/, "", p); v6[p] = $4 }
                    END { for (p in v6) if (!(p in v4)) print v6[p] }' <<< "$listeners" | sort -u)
    if [ -n "$open_all" ]; then
        while IFS= read -r addr; do
            f_resource port "${addr##*:}/tcp"
            f_evidence command "ss -tlnp" "$(awk -v a="$addr" '$4 == a { print $4, $6; exit }' <<< "$listeners")"
            warn "Service listening on all interfaces: $addr"
        done <<< "$open_all"
    else
        ok "No services unexpectedly listening on all interfaces"
    fi
}
