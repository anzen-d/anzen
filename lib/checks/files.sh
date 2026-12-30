#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/files.sh — File system security checks

# Names that are normally SUID, in a program directory of a chroot or another system
# tree. A copy in a home directory is not one of them
_KNOWN_SUID="/(s?bin|lib|lib64|libexec)/(.*/)?(ping$|ping6$|sudo$|sudoedit$|mount$|umount$|su$|passwd$|chsh$|chfn$|newgrp$|gpasswd$|pkexec$|Xorg$|ksu$|ssh-keysign$|crontab$|at$|wall$|write$|netstat$|traceroute$|traceroute6$|unix_chkpwd$|pam_timestamp_check$|pt_chown$|screen$|lockfile$)"
# Programs that no distribution ships with the SUID bit: with it, each of them gives
# any user a root shell or root's files
_NEVER_SUID='/(bash|dash|zsh|ksh|fish|env|find|vim?|vim\.[a-z]+|nano|less|more|cp|mv|dd|cat|tee|tar|sed|[gm]?awk|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|lua[0-9.]*|gdb|strace|nmap|systemctl|chmod|chown)$'
_SYSTEM_PATHS="^/(bin|sbin|usr/bin|usr/sbin|usr/lib|usr/lib64|usr/libexec|usr/lib/openssh|usr/lib/ssh|usr/local/bin|snap|opt/homebrew)/"
# Exclude SUID bits inside container image layers (overlay/volumes — not live filesystem)
_CONTAINER_PATHS="containers/storage/overlay|/var/lib/docker/overlay|/var/lib/lxc|/var/lib/containerd/|/k3s/agent/containerd/"

run_files_check() {
    section "File Permissions"

    _check_perm() {
        local file=$1 expected=$2
        [ -f "$file" ] || return 0
        local actual perm
        actual=$(stat -c "%a %U:%G" "$file" 2>/dev/null)
        perm=$(echo "$actual" | awk '{print $1}')
        # Bits granted beyond the expected maximum; stricter is fine (RHEL
        # ships /etc/shadow as 000)
        local extra=$(( 8#${perm:-0} & ~8#$expected & 8#7777 ))
        # The owner can change the file whatever the mode says
        if [[ $actual != *" root:"* ]] && [ -n "$actual" ]; then
            f_resource file "$file"
            f_evidence command "stat $file" "$actual"
            expected+=" root"
            fail "$file — $actual (expected $expected or stricter)"
            remedy "chown root $(_q "$file")"
            return
        fi
        if [ "$extra" -eq 0 ]; then
            f_resource file "$file"
            f_evidence command "stat $file" "$actual"
            ok "$file — $actual"
        elif [ $(( extra & 8#0007 )) -ne 0 ] || [ $(( extra & 8#0222 )) -ne 0 ]; then
            # Readable/writable by everyone, or writable beyond intent
            f_resource file "$file"
            f_evidence command "stat $file" "$actual, more than $expected"
            fail "$file — $actual (expected $expected or stricter)"
            remedy "chmod $expected $(_q "$file")"
        else
            f_resource file "$file"
            f_evidence command "stat $file" "$actual, more than $expected"
            warn "$file — $actual (expected $expected or stricter)"
            remedy "chmod $expected $(_q "$file")"
        fi
    }

    _check_perm /etc/passwd          644
    _check_perm /etc/shadow          640
    _check_perm /etc/group           644
    _check_perm /etc/gshadow         640
    _check_perm /etc/sudoers         440
    _check_perm /etc/ssh/sshd_config 600
    _check_perm /boot/grub/grub.cfg  600

    section "World-Writable Files"

    # Excluded trees are pruned, not filtered: "! -path" still walks them
    # (Docker image layers alone can hold 100k+ files). "dir/*" patterns —
    # built-in and EXCLUDE_PATHS alike — prune "dir"; other patterns filter.
    local excludes=(
        "/proc/*" "/sys/*" "/dev/*" "/run/*" "/tmp/*" "/var/tmp/*"
        "/var/lib/docker/*" "/var/lib/lxc/*"
        # Image layers of containerd: Docker's containerd image store, k3s
        "/var/lib/containerd/*" "/var/lib/rancher/k3s/agent/containerd/*"
        # App data dirs that legitimately use world-writable cache files
        "*/Plex Media Server/Plug-in Support/Data/*"
        "*/plex/*/cache/*"
        "*/jellyfin/*/cache/*"
        "*/transmission/*/incomplete/*"
    )
    # No "-false" to start the -o chain: BusyBox find (Alpine) rejects it, and
    # the error, hidden by 2>/dev/null, used to empty both scans
    local p prune_args=( \( -path /proc ) filter_args=()
    # shellcheck disable=SC2206  # EXCLUDE_PATHS is a space-separated glob list
    excludes+=( ${EXCLUDE_PATHS:-} )
    for p in "${excludes[@]}"; do
        if [[ "$p" == */\* ]]; then
            prune_args+=( -o -path "${p%/\*}" )
        else
            filter_args+=( ! -path "$p" )
        fi
    done
    prune_args+=( \) -prune -o )

    # -xdev stays on one file system, and /home or /var is often another one (its own
    # partition, a btrfs subvolume). Those are start points too, each device once.
    # Disks mounted outside the system tree are only named: a walk can take hours
    local roots=(/) other=() dev mnt fstype _rest devs
    devs=" $(stat -c %d / 2>/dev/null) "
    while read -r _rest mnt fstype _rest; do
        case $fstype in ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs) ;; *) continue ;; esac
        printf -v mnt '%b' "$mnt"   # a space is \040 in this file
        case $mnt in
            /var/lib/containers/*|/var/lib/kubelet/*|/snap/*) continue ;;
        esac
        for p in "${excludes[@]}"; do
            # shellcheck disable=SC2053  # a glob pattern
            [[ $mnt == $p ]] && continue 2
        done
        [ -d "$mnt" ] || continue
        dev=$(stat -c %d "$mnt" 2>/dev/null)
        [[ $devs != *" $dev "* ]] || continue
        devs+="$dev "
        case $mnt in
            /boot|/boot/*|/etc|/etc/*|/home|/home/*|/opt|/opt/*|/root|/root/*|/srv|/srv/*|/usr|/usr/*|/var|/var/*) roots+=("$mnt") ;;
            *) other+=("$mnt") ;;
        esac
    done < "${ANZEN_MOUNTS:-/proc/mounts}"

    # One walk for both scans (a second walk doubled the run time on hosts with
    # large app-data trees); SUID/SGID paths are reported further down
    local f ww_list=() suid_list=() ww_seen=0
    local ww_cap=${WW_FILE_CAP:-50}   # configurable; default cap 50 findings
    # NUL between names: with a line break in a name, the rest of it would be
    # read as the path of another file, and the remedy would change that one
    while IFS= read -r -d '' f; do
        if [ -u "$f" ] || [ -g "$f" ]; then
            suid_list+=("$f")
            # Rare: SUID and world-writable at once
            (( 8#$(stat -c %a "$f" 2>/dev/null || echo 0) & 2 )) || continue
        fi
        ww_seen=$((ww_seen+1))
        [ "$ww_seen" -le "$ww_cap" ] && ww_list+=("$f")
    done < <(find "${roots[@]}" -xdev "${prune_args[@]}" -type f \
        \( -perm -o+w ! -perm /1000 -o -perm -4000 -o -perm -2000 \) \
        "${filter_args[@]}" -print0 2>/dev/null)
    [ "${#other[@]}" -eq 0 ] || info "Other file systems not searched for world-writable and SUID files: ${other[*]}"

    local ww_count=0
    for f in ${ww_list[@]+"${ww_list[@]}"}; do
        f_resource file "$f"
        f_evidence command "find / -xdev -type f -perm -o+w" "$f"
        fail "World-writable file: $f"
        remedy "chmod o-w $(_q "$f")"
        ww_count=$((ww_count+1))
    done
    if [ "$ww_seen" -gt "$ww_cap" ]; then
        f_cut files.world_writable.file
        f_evidence command "find / -xdev -type f -perm -o+w" "$ww_seen files"
        warn "World-writable scan capped at $ww_cap — set WW_FILE_CAP in anzen.conf or add EXCLUDE_PATHS"
    fi

    [ "$ww_count" -eq 0 ] && ok "No world-writable files found"

    for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] || continue
        # One finding per entry: a multi-line remedy would run the second
        # path as a command in remediate.sh
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            f_resource file "$f"
            f_evidence command "find $d -perm -o+w" "$f"
            fail "World-writable cron entry: $f"
            remedy "chmod o-w $(_q "$f")"
        done < <(find "$d" ! -type l -perm -o+w 2>/dev/null)
    done

    section "SUID / SGID Binaries"

    local entry suid_count=0
    for f in ${suid_list[@]+"${suid_list[@]}"}; do
        [[ ! $f =~ $_CONTAINER_PATHS ]] || continue
        if ! [[ $f =~ $_NEVER_SUID ]]; then
            [[ ! $f =~ $_SYSTEM_PATHS && ! $f =~ $_KNOWN_SUID ]] || continue
        fi
        # Also allow paths from CUSTOM_SUID_WHITELIST config
        for entry in ${CUSTOM_SUID_WHITELIST:-}; do
            [[ ! $f =~ ^${entry}$ ]] || continue 2
        done
        f_resource file "$f"
        f_evidence command "find / -xdev -type f -perm -4000 -o -perm -2000" "$f"
        warn "Unexpected SUID/SGID binary: $f"
        remedy "# check first that it does not need SUID (browser sandbox, vendor tool), then: chmod -s $(_q "$f")"
        suid_count=$((suid_count+1))
    done
    if [ "$suid_count" -eq 0 ]; then
        ok "No unexpected SUID/SGID binaries found"
    fi
}
