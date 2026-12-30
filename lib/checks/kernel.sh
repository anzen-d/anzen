#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/kernel.sh — Kernel hardening (sysctl) and MAC framework

_SYSCTL_CONF="/etc/sysctl.d/99-anzen-hardening.conf"

# _kernel_seen KEY VALUE — resource and evidence of a finding about a sysctl
_kernel_seen() { f_resource sysctl "$1"; f_evidence command "sysctl -n $1" "$2"; }

# _redirect_ifaces ipv4|ipv6 accept|send — interfaces where the setting is 1 and
# takes effect although conf.all is 0. A host (forwarding off) accepts redirects
# when "all" or the interface says so, IPv6 looks at the interface only; a router
# sends them when one of the two says so (ip-sysctl.rst of the kernel)
_redirect_ifaces() {
    local f dir name on fwd
    for f in "${ANZEN_PROC:-/proc}/sys/net/$1/conf"/*/"$2_redirects"; do
        dir=${f%/*}; name=${dir##*/}
        case $name in all|default|lo) continue ;; esac
        { read -r on < "$f"; read -r fwd < "$dir/forwarding"; } 2>/dev/null || continue
        [ "$on" = 1 ] || continue
        case $2$fwd in accept0|send1) printf '%s ' "$name" ;; esac
    done
}

# _redirect_remedy ipv4|ipv6 accept|send
_redirect_remedy() {
    remedy "for f in /proc/sys/net/$1/conf/*/$2_redirects; do echo 0 > \"\$f\"; done; echo 'net.$1.conf.all.$2_redirects=0' >> $_SYSCTL_CONF; echo 'net.$1.conf.default.$2_redirects=0' >> $_SYSCTL_CONF"
}

run_kernel_check() {
    section "Kernel Hardening (sysctl)"

    _sysctl_check() {
        local key=$1 expected=$2 label=${3:-$1} severity=${4:-warn}
        local val
        val=$(_sysctl "$key" 2>/dev/null)
        if [ -z "$val" ]; then
            info "$label: not available on this kernel"
            return
        fi
        if [ "$val" = "$expected" ]; then
            _kernel_seen "$key" "$val"
            ok "$label: $val"
        else
            _kernel_seen "$key" "$val"
            [ "$severity" = "fail" ] && fail "$label: $val (expected $expected)" \
                                     || warn "$label: $val (expected $expected)"
            remedy "sysctl -w ${key}=${expected} && echo '${key}=${expected}' >> $_SYSCTL_CONF"
        fi
    }

    _sysctl_check kernel.randomize_va_space       2 "ASLR"                       warn
    _sysctl_check kernel.dmesg_restrict           1 "dmesg_restrict"              warn
    _sysctl_check kernel.kptr_restrict            2 "kptr_restrict"               warn
    _sysctl_check net.ipv4.tcp_syncookies         1 "TCP SYN cookies"             warn
    _sysctl_check net.ipv4.conf.all.log_martians  1 "Log martian packets"         warn
    _sysctl_check net.ipv4.conf.all.rp_filter     1 "Reverse path filtering"      warn
    local fam ifs
    for fam in 4 6; do
        ifs=$(_redirect_ifaces "ipv$fam" accept)
        if [ -n "$ifs" ] && [ "$(_sysctl "net.ipv$fam.conf.all.accept_redirects" 2>/dev/null)" = 0 ]; then
            _kernel_seen "net.ipv$fam.conf.INTERFACE.accept_redirects" "1 on: $ifs"
            warn "ICMP redirects (IPv$fam) accepted by single interfaces, although conf.all is 0"
            _redirect_remedy "ipv$fam" accept
        else
            _sysctl_check "net.ipv$fam.conf.all.accept_redirects" 0 "ICMP redirects (IPv$fam)" warn
        fi
    done
    _sysctl_check net.ipv4.conf.all.accept_source_route 0 "Source routing (IPv4)" warn
    _sysctl_check net.ipv6.conf.all.accept_source_route 0 "Source routing (IPv6)" warn
    _sysctl_check net.ipv4.icmp_echo_ignore_broadcasts 1 "Ignore ICMP broadcasts" warn
    _sysctl_check fs.protected_symlinks  1 "Protected symlinks"  warn
    _sysctl_check fs.protected_hardlinks 1 "Protected hardlinks" warn

    local fwd
    fwd=$(_sysctl net.ipv4.ip_forward 2>/dev/null)
    if [ -z "$fwd" ]; then
        f_status error
        _kernel_seen net.ipv4.ip_forward "not readable"
        info "net.ipv4.ip_forward: could not be read"
    elif [ "$fwd" = "1" ]; then
        _kernel_seen net.ipv4.ip_forward "$fwd"
        warn "IP forwarding enabled — verify intent (expected on routers/container hosts)"
    else
        _kernel_seen net.ipv4.ip_forward "$fwd"
        ok "IP forwarding disabled"
    fi

    fwd=$(_sysctl net.ipv6.conf.all.forwarding 2>/dev/null)
    # No such key: the kernel has no IPv6 and forwards none
    _kernel_seen net.ipv6.conf.all.forwarding "${fwd:-not available}"
    [ "$fwd" = "1" ] && warn "IPv6 forwarding enabled — verify intent" || ok "IPv6 forwarding disabled"

    local sr
    sr=$(_sysctl net.ipv4.conf.all.send_redirects 2>/dev/null)
    if [ -z "$sr" ]; then
        f_status error
        _kernel_seen net.ipv4.conf.all.send_redirects "not readable"
        info "net.ipv4.conf.all.send_redirects: could not be read"
    elif [ "$sr" = "1" ]; then
        _kernel_seen net.ipv4.conf.all.send_redirects "$sr"
        warn "Sending ICMP redirects enabled"
        remedy "sysctl -w net.ipv4.conf.all.send_redirects=0 && echo 'net.ipv4.conf.all.send_redirects=0' >> $_SYSCTL_CONF"
    elif ifs=$(_redirect_ifaces ipv4 send); [ -n "$ifs" ]; then
        _kernel_seen net.ipv4.conf.INTERFACE.send_redirects "1 on: $ifs"
        warn "Sending ICMP redirects enabled on single interfaces, although conf.all is 0"
        _redirect_remedy ipv4 send
    else
        _kernel_seen net.ipv4.conf.all.send_redirects "$sr"
        ok "Sending ICMP redirects disabled"
    fi

    # Unprivileged eBPF is a recurring kernel exploit path; 1 (off for good)
    # and 2 (off, root may re-enable) are both safe
    local bpf
    bpf=$(_sysctl kernel.unprivileged_bpf_disabled 2>/dev/null)
    if [ -z "$bpf" ]; then
        info "kernel.unprivileged_bpf_disabled: not available on this kernel"
    elif [ "$bpf" = "1" ] || [ "$bpf" = "2" ]; then
        _kernel_seen kernel.unprivileged_bpf_disabled "$bpf"
        ok "Unprivileged eBPF disabled ($bpf)"
    else
        _kernel_seen kernel.unprivileged_bpf_disabled "$bpf"
        warn "kernel.unprivileged_bpf_disabled=$bpf — any user can load eBPF programs"
        remedy "sysctl -w kernel.unprivileged_bpf_disabled=1 && echo 'kernel.unprivileged_bpf_disabled=1' >> $_SYSCTL_CONF"
    fi

    # Yama ptrace_scope 0 lets a process read the memory of any other process
    # of the same user (SSH agent keys, browser sessions)
    local pt
    pt=$(_sysctl kernel.yama.ptrace_scope 2>/dev/null)
    if [ -z "$pt" ]; then
        info "kernel.yama.ptrace_scope: Yama not available on this kernel"
    elif [ "$pt" = "0" ]; then
        _kernel_seen kernel.yama.ptrace_scope "$pt"
        warn "kernel.yama.ptrace_scope=0 — processes can attach to any process of the same user"
        remedy "sysctl -w kernel.yama.ptrace_scope=1 && echo 'kernel.yama.ptrace_scope=1' >> $_SYSCTL_CONF"
    else
        _kernel_seen kernel.yama.ptrace_scope "$pt"
        ok "ptrace restricted (kernel.yama.ptrace_scope=$pt)"
    fi

    # Line-discipline autoload lets any user load old TTY line-discipline
    # modules (a source of local root exploits) by opening a TTY with them
    local ld
    ld=$(_sysctl dev.tty.ldisc_autoload 2>/dev/null)
    if [ "$ld" = "1" ]; then
        _kernel_seen dev.tty.ldisc_autoload "$ld"
        warn "dev.tty.ldisc_autoload=1 — unprivileged users can load TTY line-discipline modules"
        remedy "sysctl -w dev.tty.ldisc_autoload=0 && echo 'dev.tty.ldisc_autoload=0' >> $_SYSCTL_CONF"
    elif [ "$ld" = "0" ]; then
        _kernel_seen dev.tty.ldisc_autoload "$ld"
        ok "TTY line-discipline autoload disabled"
    fi

    # kexec replaces the running kernel (bypassing Secure Boot and module
    # signing). Disabling it is one-way until reboot and breaks kdump: INFO
    local kx
    kx=$(_sysctl kernel.kexec_load_disabled 2>/dev/null)
    if [ "$kx" = "1" ]; then
        _kernel_seen kernel.kexec_load_disabled "$kx"
        ok "kexec loading disabled"
    elif [ "$kx" = "0" ]; then
        info "kernel.kexec_load_disabled=0 — root can boot another kernel with kexec (set 1 if you do not use kdump)"
    fi

    local sd
    sd=$(_sysctl fs.suid_dumpable 2>/dev/null)
    if [ "$sd" = "0" ]; then
        _kernel_seen fs.suid_dumpable "$sd"
        ok "SUID core dumps disabled"
    elif [ -z "$sd" ]; then
        info "fs.suid_dumpable: not available on this kernel"
    else
        _kernel_seen fs.suid_dumpable "$sd"
        warn "fs.suid_dumpable=$sd (recommended: 0)"
        remedy "sysctl -w fs.suid_dumpable=0 && echo 'fs.suid_dumpable=0' >> $_SYSCTL_CONF"
    fi

    section "MAC Framework (AppArmor / SELinux)"

    local mac_found=false

    if ! command -v aa-status &>/dev/null; then
        if [ -d /sys/kernel/security/apparmor ]; then
            f_status error
            info "AppArmor is in the kernel, but aa-status is not installed: profiles not checked"
            mac_found=true
        fi
    else
        if aa-status --enabled 2>/dev/null; then
            local profiles enforcing
            profiles=$(aa-status 2>/dev/null | grep "profiles are loaded" | awk '{print $1}')
            enforcing=$(aa-status 2>/dev/null | grep "profiles are in enforce mode" | awk '{print $1}')
            f_evidence command aa-status "${profiles:-?} profiles loaded, ${enforcing:-?} in enforce mode"
            if [ "$enforcing" = 0 ]; then
                warn "AppArmor is on, but no profile is in enforce mode"
                remedy "# load the profiles of your distribution (package apparmor, on Debian and Ubuntu also apparmor-profiles): systemctl enable --now apparmor. Then check with aa-status"
            else ok "AppArmor enabled (${profiles:-?} profiles, ${enforcing:-?} enforcing)"; fi
            mac_found=true
        else
            f_evidence command "aa-status --enabled" "exit status not 0"
            warn "AppArmor present but not enabled"
            remedy "# AppArmor is off in the kernel: remove apparmor=0 from the kernel command line, or add security=apparmor, update the boot loader and restart the machine. Then check with aa-status"
        fi
    fi

    if command -v getenforce &>/dev/null; then
        local se
        se=$(getenforce 2>/dev/null)
        case "$se" in
            Enforcing)  f_evidence command getenforce "$se"
                        ok "SELinux: Enforcing"; mac_found=true ;;
            Permissive) f_evidence command getenforce "$se"
                        warn "SELinux: Permissive — not enforcing"
                        remedy "setenforce 1 && sed -i 's/^SELINUX=permissive/SELINUX=enforcing/' /etc/selinux/config  # first read what the policy would deny: ausearch -m AVC. Undo: setenforce 0" ;;
            Disabled)   f_evidence command getenforce "$se"
                        warn "SELinux: Disabled"
                        remedy "sed -i 's/^SELINUX=disabled/SELINUX=permissive/' /etc/selinux/config && fixfiles onboot && reboot  # permissive first: files made while SELinux was off have no label. Set enforcing after ausearch -m AVC shows nothing that you need" ;;
        esac
    fi

    $mac_found || warn "No MAC framework active (AppArmor or SELinux)"
}
