#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# lib/utils.sh — Shared utility functions (sourced early by anzen.sh)

# _group_can_write PERMS OWNER GROUP — true if a group other than root or the
# owner's private group (same name, the default with umask 002) may write
_group_can_write() {
    (( 8#$1 & 8#20 )) && [ "$3" != root ] && [ "$3" != "$2" ]
}

# Succeed only if FILE is owned by the current user (or root) and nobody else
# can change it: not world-writable, not writable by a shared group, and not in
# a directory where another user could replace it
_trusted_file() {
    local f="$1" owner perms group dir
    owner=$(stat -c '%U' "$f" 2>/dev/null) || { echo "ERROR: Cannot stat $f" >&2; return 1; }
    perms=$(stat -c '%a' "$f" 2>/dev/null)
    if [ "$owner" != "$(id -un)" ] && [ "$owner" != "root" ]; then
        echo "ERROR: '$f' owned by '$owner' — refusing to use it" >&2; return 1
    fi
    if (( 8#$perms & 2 )); then
        echo "ERROR: '$f' is world-writable — refusing to use it" >&2; return 1
    fi
    group=$(stat -c '%G' "$f" 2>/dev/null)
    if _group_can_write "$perms" "$owner" "$group"; then
        echo "ERROR: '$f' is writable by group '$group' — refusing to use it" >&2; return 1
    fi
    dir=$(dirname "$f")
    read -r perms owner group < <(stat -L -c '%a %U %G' "$dir" 2>/dev/null)
    if [ "$owner" != root ] && [ "$owner" != "$(id -un)" ] && [ "$owner" != "$(_invoking_user)" ]; then
        echo "ERROR: '$dir' owned by '$owner' — refusing to use '$f'" >&2; return 1
    fi
    # In a sticky directory such as /tmp only the owner can replace a file
    if ! (( 8#$perms & 8#1000 )) \
        && { (( 8#$perms & 2 )) || _group_can_write "$perms" "$owner" "$group"; }; then
        echo "ERROR: directory '$dir' is writable by other users — refusing to use '$f'" >&2; return 1
    fi
}

# Source a config file only if _trusted_file accepts it
_safe_source_config() {
    _trusted_file "$1" || return 1
    # shellcheck source=/dev/null
    source "$1"
}

# _invoking_user — the person behind the audit: SUDO_USER under sudo, so
# user-level checks (sudo rules, docker group, AllowUsers) are not about root
_invoking_user() { echo "${SUDO_USER:-$(id -un)}"; }

# Run a command with root privileges without ever prompting: directly when
# already root, via passwordless sudo otherwise, else unprivileged (the caller
# then sees whatever partial output a normal user gets)
_priv() {
    if [ "$EUID" -eq 0 ]; then
        "$@"
    elif command -v sudo &>/dev/null && sudo -n true 2>/dev/null; then
        sudo -n "$@"
    else
        "$@"
    fi
}

# _svc_listen_addrs PORT — local addresses with a TCP listener on PORT
_svc_listen_addrs() {
    ss -tln 2>/dev/null | awk 'NR>1{print $4}' | grep -E ":$1\$" | sed -E "s/:$1\$//; s/^\[//; s/\]\$//; s/%.*//"
}

# _svc_public_tcp PORT — true if PORT listens on a non-loopback address
_svc_public_tcp() {
    grep -qvE '^(127\.|::1$)' < <(_svc_listen_addrs "$1")
}

# _svc_probe_addr PORT — address to connect to for a local probe of PORT
_svc_probe_addr() {
    local a
    a=$(_svc_listen_addrs "$1" | head -1)
    case "$a" in
        "") ;;
        0.0.0.0|\*|::) echo 127.0.0.1 ;;
        *) echo "$a" ;;
    esac
}

# _svc_http ADDR PORT PATH [JSON_BODY] [USER:PASS] — "STATUS<TAB>first 2 KB of body" of a
# plain-HTTP request to a local service (GET, or POST with a JSON body); 3 s timeout
_svc_http() {
    command -v curl &>/dev/null || return 1
    local host=$1 out opts=()
    case $host in *:*) host="[$host]" ;; esac
    [ -n "${4:-}" ] && opts+=(-H 'Content-Type: application/json' -d "$4")
    [ -n "${5:-}" ] && opts+=(-u "$5")
    out=$(curl -s -m 3 ${opts[@]+"${opts[@]}"} -w '\n%{http_code}' "http://$host:$2$3" 2>/dev/null) || return 1
    printf '%s\t%s\n' "${out##*$'\n'}" "$(printf '%s' "${out%$'\n'*}" | head -c 2048 | tr '\n\t' '  ')"
}

# _svc_probe ADDR PORT PAYLOAD — send PAYLOAD (printf format) and print the
# first bytes of the reply; local connections only, 2 s timeout
_svc_probe() {
    command -v timeout &>/dev/null || return 1
    # shellcheck disable=SC2016
    timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2" || exit 1; printf "$3" >&3; head -c 64 <&3' _ "$1" "$2" "$3" 2>/dev/null
}
