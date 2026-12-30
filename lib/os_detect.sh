#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# lib/os_detect.sh — Detect OS family and package manager

OS_ID=""
OS_VERSION=""
OS_PRETTY=""
OS_FAMILY=""   # debian | rhel | arch | alpine | suse | other
PKG_MGR=""     # apt | dnf | yum | pacman | apk | zypper
INIT_SYS=""    # systemd | openrc | sysv | unknown

# Cron and a normal user often have no sbin directory in PATH: sshd, auditctl and
# aa-status would look as if they were not installed. path_check reads the old value
_ANZEN_PATH=$PATH
for _d in /usr/local/sbin /usr/sbin /sbin; do
    [[ ":$PATH:" == *":$_d:"* ]] || PATH="${PATH:+$PATH:}$_d"
done
unset _d

# _svc_state NAME... — "active" when one of the services runs. Alpine has OpenRC,
# others have init scripts: without systemctl every service looked stopped
_svc_state() {
    local s
    for s in "$@"; do
        if command -v systemctl &>/dev/null; then systemctl is-active "$s" &>/dev/null
        elif command -v rc-service &>/dev/null; then rc-service "$s" status &>/dev/null
        else service "$s" status &>/dev/null; fi && { echo active; return 0; }
    done
    echo inactive
    return 1
}

detect_os() {
    ID_LIKE=""
    if [ -f "${ANZEN_ETC:-/etc}/os-release" ]; then
        . "${ANZEN_ETC:-/etc}/os-release"
        OS_ID="${ID:-unknown}"
        OS_VERSION="${VERSION_ID:-}"
        OS_PRETTY="${PRETTY_NAME:-$ID}"
    elif [ -f /etc/redhat-release ]; then
        OS_PRETTY=$(cat /etc/redhat-release)
        OS_ID="rhel"
    else
        OS_PRETTY="Unknown Linux"
        OS_ID="unknown"
    fi

    # A derivative that is not named here says in ID_LIKE what it is built on
    local id
    for id in "$OS_ID" ${ID_LIKE:-}; do
    case "$id" in
        ubuntu|debian|linuxmint|pop|kali|raspbian)
            OS_FAMILY="debian" ; PKG_MGR="apt" ;;
        rhel|centos|fedora|rocky|almalinux|ol|amzn)
            OS_FAMILY="rhel"
            command -v dnf &>/dev/null && PKG_MGR="dnf" || PKG_MGR="yum" ;;
        arch|manjaro|endeavouros)
            OS_FAMILY="arch" ; PKG_MGR="pacman" ;;
        alpine)
            OS_FAMILY="alpine" ; PKG_MGR="apk" ;;
        opensuse*|sles|suse)
            OS_FAMILY="suse" ; PKG_MGR="zypper" ;;
        *)
            OS_FAMILY="other"
            for m in apt dnf yum pacman apk zypper; do
                command -v $m &>/dev/null && PKG_MGR=$m && break
            done
            continue ;;
    esac
    break
    done

    if pidof systemd &>/dev/null || [ -d /run/systemd/system ]; then
        INIT_SYS="systemd"
    elif [ -f /sbin/openrc ]; then
        INIT_SYS="openrc"
    elif [ -f /sbin/init ]; then
        INIT_SYS="sysv"
    else
        INIT_SYS="unknown"
    fi

    export OS_ID OS_VERSION OS_PRETTY OS_FAMILY PKG_MGR INIT_SYS
}

detect_os
