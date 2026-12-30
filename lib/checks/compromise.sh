#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/compromise.sh — Indicators of compromise
#
# Hardening checks ask "could someone get in?"; these ask "is someone in?".
# Few, high-signal checks: a preloaded library, programs running from temp
# dirs or memory, cryptominers, kernel modules with no file on disk.

# Typical cryptominer process names and mining-pool ports
_IOC_MINERS='^(xmrig|xmr-stak|kdevtmpfsi|kinsing|minerd|cpuminer|nbminer|t-rex|lolminer|phoenixminer|ethminer|xmrig-notls)$'
_IOC_POOL_PORTS=' 3333 4444 5555 7777 14433 14444 45560 45700 '

# Known-bad servers and files from lib/data/ioc.tsv (supply-chain worms).
# Connections: every established TCP peer against the "ip" lines. Files: the
# loader the ChainDrop worm plants next to editor/agent settings
# (.claude/setup.mjs, .vscode/setup.mjs) in project folders under IOC_SCAN_DIRS.
_compromise_ioc_check() {
    local data="${ANZEN_IOC_FILE:-$ANZEN_DIR/lib/data/ioc.tsv}" hits=0
    [ -r "$data" ] || return 0
    local type value incident name _ref ss_ok=true

    local peers
    peers=$(ss -Htn state established 2>/dev/null) || ss_ok=false
    if $ss_ok; then
        # Peer column of "ss state established", without port, brackets, v4-mapped prefix
        peers=$(awk '{ print $4 }' <<< "$peers" \
                | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff://' | sort -u)
        while IFS=$'\t' read -r type value incident name _ref; do
            [ "$type" = "ip" ] || continue
            grep -qxF "$value" <<< "$peers" || continue
            f_resource address "$value"
            f_evidence command "ss -tn state established" "peer $value"
            fail "Connection to a known malware server: $value ($incident, $name)"
            remedy "ss -tnp state established | grep -F $(_q "$value")  # find the process, isolate the host, rotate every credential it could read"
            hits=$((hits + 1))
        done < "$data"
    fi

    local dirs="${IOC_SCAN_DIRS:-/home /root /srv /opt /var/www}" roots=() d f sum cfg
    for d in $dirs; do [ -d "$d" ] && roots+=("$d"); done
    local loaders scan_ok=true
    if [ "${#roots[@]}" -gt 0 ] && command -v sha256sum &>/dev/null; then
        # 124: timeout. Other failures are folders this user cannot read
        loaders=$(timeout "${IOC_SCAN_TIMEOUT:-120}" find "${roots[@]}" -xdev -maxdepth 8 \
                    \( -name node_modules -o -name .git -o -name proc \) -prune -o \
                    -type f -name setup.mjs \( -path '*/.claude/*' -o -path '*/.vscode/*' \) -print 2>/dev/null)
        [ $? -ne 124 ] || scan_ok=false
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            sum=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
            incident=$(awk -F'\t' -v h="$sum" '$1 == "sha256" && $2 == h { print $3 ", " $4; exit }' "$data")
            if [ -n "$incident" ]; then
                f_resource file "$f"
                f_evidence file "$f" "sha256 $sum"
                fail "Known malware file: $f ($incident)"
                remedy "# do not open the project in an editor or agent; delete $(_q "${f%/*}")/setup.mjs and the hook that starts it, rotate npm/GitHub/cloud credentials used on this host"
                hits=$((hits + 1))
                continue
            fi
            # Unknown hash: only suspicious when the settings next to it start it
            cfg=""
            case $f in
                */.claude/setup.mjs) cfg="${f%/*}/settings.json" ;;
                */.vscode/setup.mjs) cfg="${f%/*}/tasks.json" ;;
            esac
            if [ -n "$cfg" ] && grep -qs 'setup\.mjs' "$cfg"; then
                f_resource file "$cfg"
                f_evidence file "$cfg" "starts setup.mjs"
                warn "Editor settings start a setup.mjs loader, as the ChainDrop worm does: $cfg"
                remedy "# read $(_q "$f") and $(_q "$cfg"); if you did not write them, treat the project and its credentials as compromised"
                hits=$((hits + 1))
            fi
        done <<< "$loaders"
    fi
    if ! $ss_ok; then
        f_status error
        f_evidence command "ss -tn state established" "ss is missing or failed"
        warn "Could not check connections against the known malware servers: ss failed"
    fi
    if ! $scan_ok; then
        f_status error
        f_evidence command "find ${roots[*]} -name setup.mjs" "stopped after ${IOC_SCAN_TIMEOUT:-120} seconds"
        warn "Search for malware loader files did not finish (IOC_SCAN_TIMEOUT)"
    fi
    [ "$hits" -eq 0 ] && $ss_ok && $scan_ok && ok "No known malware servers or loader files (supply-chain indicators)"
    return 0
}

run_compromise_check() {
    section "Indicators of Compromise"
    # Overridable for tests
    local preload="${ANZEN_LD_SO_PRELOAD:-/etc/ld.so.preload}" proc="${ANZEN_PROC:-/proc}"

    # 1. /etc/ld.so.preload: every program loads these libraries first
    local libs qlibs="" _l
    libs=$(grep -vE '^[[:space:]]*(#|$)' "$preload" 2>/dev/null | tr '\n' ' ')
    if [ -n "$libs" ]; then
        # The file is written by whoever planted it: every word is quoted
        for _l in $libs; do qlibs+=" $(_q "$_l")"; done
        f_resource file "$preload"
        f_evidence file "$preload" "$libs"
        fail "$preload preloads into every program: $libs— a common rootkit technique"
        remedy "ls -l$qlibs; dpkg -S$qlibs || rpm -qf$qlibs  # remove $(_q "$preload") unless you know why it exists"
    elif [ -e "$preload" ] && [ ! -r "$preload" ]; then
        f_resource file "$preload"
        f_status error
        warn "Could not read $preload"
    else
        ok "No libraries preloaded via $preload"
    fi

    _compromise_ioc_check

    if [ "$EUID" -ne 0 ] && [ -z "${ANZEN_PROC:-}" ]; then
        info "Process checks need root — skipped"
        return 0
    fi

    # 2. Processes running from temp dirs or from memory (fileless)
    local d pid exe comm tmp_hits=0 restart=() miners=0
    for d in "$proc"/[0-9]*; do
        pid=${d##*/}
        exe=$(readlink "$d/exe" 2>/dev/null) || continue
        comm=$(cat "$d/comm" 2>/dev/null)
        case $exe in
            /tmp/*|/var/tmp/*|/dev/shm/*)
                f_resource process "$comm"
                f_evidence file "$d/exe" "$exe"
                fail "Process running from a temp dir: $comm (pid $pid) $exe"
                remedy "ls -l $d/exe; cat $d/cmdline | tr '\\0' ' '  # inspect, then kill $pid and find how it got there"
                tmp_hits=$((tmp_hits + 1)) ;;
            /memfd:*)
                # runc re-executes itself from a memfd while starting containers
                case $exe in /memfd:runc*) ;; *)
                    f_resource process "$comm"
                    f_evidence file "$d/exe" "$exe"
                    warn "Process running from memory (no file on disk): $comm (pid $pid) $exe"
                    remedy "cat $d/cmdline | tr '\\0' ' '; ls -l $d/fd  # fileless malware runs this way"
                    tmp_hits=$((tmp_hits + 1)) ;;
                esac ;;
            *" (deleted)")
                # Usually an update replaced the binary of a running program
                restart+=("$comm") ;;
        esac
        if [[ "$comm" =~ $_IOC_MINERS ]]; then
            f_resource process "$comm"
            f_evidence file "$d/exe" "$exe"
            fail "Cryptominer process: $comm (pid $pid) $exe"
            remedy "kill $pid  # then find the cron job, unit or container that starts it"
            miners=$((miners + 1))
        fi
    done
    [ "$tmp_hits" -eq 0 ] && ok "No processes running from temp dirs or memory"
    if [ "${#restart[@]}" -gt 0 ]; then
        info "${#restart[@]} process(es) still run a binary an update replaced — restart them: $(printf '%s\n' "${restart[@]}" | sort -u | head -10 | tr '\n' ' ')"
    fi

    # 3. Established connections to typical mining-pool ports
    local conns conns_ok=true
    if [ -z "${ANZEN_PROC:-}" ]; then
        conns=$(ss -Htnp state established 2>/dev/null) || conns_ok=false
        # "state established" output: Recv-Q Send-Q Local Peer Process
        local line peer rport own listening
        # 45560 and 45700 are also ports a client gets by chance: a connection to
        # a port that listens here came in
        listening=" $(ss -Htln 2>/dev/null | awk '{ sub(/.*:/, "", $4); print $4 }' | tr '\n' ' ') "
        while IFS= read -r line; do
            read -r _ _ own peer _ <<< "$line"; rport=${peer##*:}
            [[ "$_IOC_POOL_PORTS" == *" $rport "* ]] || continue
            [[ "$listening" != *" ${own##*:} "* ]] || continue
            # A local service on one of these ports is not a pool
            case $peer in 127.*|"[::1]"*|"[::ffff:127."*) continue ;; esac
            f_resource address "$peer"
            f_evidence command "ss -tnp state established" "$(tr -s ' ' <<< "$line")"
            warn "Outbound connection to a typical mining-pool port: $peer $(grep -o 'users:(("[^"]*"' <<< "$line" | cut -d'"' -f2)"
            remedy "ss -tnp state established | grep ':${rport//[!0-9]/}'  # check what this process is and why it connects there"
            miners=$((miners + 1))
        done <<< "$conns"
    fi
    if ! $conns_ok; then
        f_status error
        f_evidence command "ss -tnp state established" "ss is missing or failed"
        warn "Could not check for mining-pool connections: ss failed"
    fi
    [ "$miners" -eq 0 ] && $conns_ok && ok "No cryptominer processes or mining-pool connections"

    # 4. Kernel modules loaded without a module file (a rootkit loads its
    # module and deletes the file). Not inside containers: they see the host's
    # modules but not its /lib/modules (LXC has no marker file)
    if command -v modinfo &>/dev/null && [ -r "$proc/modules" ] \
       && ! systemd-detect-virt -cq 2>/dev/null \
       && [ ! -f /.dockerenv ] && [ ! -f /run/.containerenv ]; then
        local m missing=()
        while read -r m _; do
            modinfo -F filename "$m" &>/dev/null || missing+=("$m")
        done < "$proc/modules"
        if [ "${#missing[@]}" -gt 0 ]; then
            f_resource kernel_module "${missing[0]}"
            f_evidence command "modinfo -F filename" "no file for: ${missing[*]}"
            warn "Loaded kernel module(s) with no file on disk: ${missing[*]} — rootkit, or a module whose file was removed"
            remedy "cat /sys/module/$(_q "${missing[0]}")/taint 2>/dev/null; dmesg | grep -i -- $(_q "${missing[0]}")  # verify where it came from"
        else
            ok "Every loaded kernel module has a file on disk"
        fi
    fi
}
