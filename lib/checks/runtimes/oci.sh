#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/oci.sh — Checks for OCI-compatible runtimes: Docker, Podman, nerdctl

# _dj_has REGEX — true if /etc/docker/daemon.json holds REGEX, read without its
# spaces and line breaks: "key":value, not a "true" that belongs to another key
_dj_has() { grep -qE "$1" < <(tr -d '[:space:]' < /etc/docker/daemon.json 2>/dev/null); }

_oci_daemon_checks() {
    local rt=$1
    case "$rt" in
    docker)
        if [ -S /var/run/docker.sock ]; then
            local sm sg
            sm=$(stat -c "%a" /var/run/docker.sock 2>/dev/null)
            sg=$(stat -c "%G" /var/run/docker.sock 2>/dev/null)
            if [ $((8#${sm:-0} & 8#002)) -ne 0 ]; then
                f_resource file /var/run/docker.sock
                f_evidence command "stat /var/run/docker.sock" "mode $sm, group $sg"
                fail "Docker socket world-writable  [CIS 1.2.1]"
                remedy "chmod 660 /var/run/docker.sock"
            else
                f_resource file /var/run/docker.sock
                f_evidence command "stat /var/run/docker.sock" "mode $sm, group $sg"
                ok "Docker socket permissions OK ($sm, group: $sg)"
            fi
        fi

        local dj="/etc/docker/daemon.json"
        if [ -f "$dj" ]; then
            if _dj_has '"no-new-privileges":true'; then
                f_resource service docker
                f_evidence file "$dj" "no-new-privileges is true"
                ok "Docker: no-new-privileges=true  [CIS 2.18]"
            else
                f_resource service docker
                f_evidence file "$dj" "no-new-privileges is not true"
                warn "Docker: no-new-privileges not set globally  [CIS 2.18]"
                remedy "# Add to $dj: \"no-new-privileges\": true"
            fi
            if _dj_has '"userns-remap":"[^"]'; then
                f_resource service docker
                f_evidence file "$dj" "userns-remap is set"
                ok "Docker: user namespace remapping configured  [CIS 2.8]"
            else
                f_resource service docker
                f_evidence file "$dj" "userns-remap is not set"
                warn "Docker: userns-remap not configured  [CIS 2.8]"
                remedy "# Best on a new Docker installation: existing images and containers are hidden after it, and files in bind mounts belong to other user IDs. Add to $dj: \"userns-remap\": \"default\""
            fi
            if _dj_has '"live-restore":true'; then
                f_resource service docker
                f_evidence file "$dj" "live-restore is true"
                ok "Docker: live-restore enabled"
            else
                f_resource service docker
                f_evidence file "$dj" "live-restore is not true"
                warn "Docker: live-restore not enabled"
                remedy "# Add to $dj: \"live-restore\": true"
            fi
        else
            info "No /etc/docker/daemon.json found"
        fi

        # CVE-2026-34040: an oversized API request body reaches the daemon
        # without the authorization plugin seeing it (fixed in 29.3.1)
        local authz dver
        authz=$(docker info --format '{{join .Plugins.Authorization " "}}' 2>/dev/null)
        dver=$(docker version --format '{{.Server.Version}}' 2>/dev/null)
        if [ -n "$authz" ] && [[ "$dver" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] \
           && [ "$(printf '%s\n' "${BASH_REMATCH[0]}" 29.3.1 | sort -V | head -1)" != "29.3.1" ]; then
            f_resource service docker
            f_evidence command "docker version" "server $dver, authorization plugin(s): $authz"
            warn "Docker Engine older than 29.3.1 with an authorization plugin: an oversized API request skips the plugin (CVE-2026-34040)"
            remedy "# installed: $(_q "$dver"), plugin(s): $(_q "$authz") — update Docker Engine to 29.3.1 or later (a distribution package may carry the fix under an older number)"
        fi

        # Docker Content Trust is retired (Notary v1 at notary.docker.io shuts down
        # 2026-12-08): with it on, pulls of unsigned tags fail. INFO, no remedy
        [ "${DOCKER_CONTENT_TRUST:-0}" = "1" ] \
            && ok "DOCKER_CONTENT_TRUST=1  [CIS 4.5]" \
            || info "DOCKER_CONTENT_TRUST not set  [CIS 4.5]"
        ;;

    podman)
        local uid; uid=$(id -u 2>/dev/null)
        f_resource service podman
        f_evidence command "id -u" "$uid"
        [ "$uid" -eq 0 ] \
            && { warn "Podman running as root — consider rootless mode"
                 remedy "# Run Podman as a non-root user for better isolation"; } \
            || ok "Podman running rootless (uid=$uid)"

        local sock="/run/user/${uid}/podman/podman.sock"
        if [ -S "$sock" ]; then
            local sm; sm=$(stat -c "%a" "$sock" 2>/dev/null)
            f_resource file "$sock"
            f_evidence command "stat $sock" "mode $sm"
            [ $((8#${sm:-0} & 8#002)) -ne 0 ] \
                && { fail "Podman socket world-writable: $sock"
                     remedy "chmod 660 $(_q "$sock")"; } \
                || ok "Podman socket permissions OK"
        fi
        ;;

    nerdctl)
        local sock="/run/containerd/containerd.sock"
        if [ -S "$sock" ]; then
            local sm; sm=$(stat -c "%a" "$sock" 2>/dev/null)
            f_resource file "$sock"
            f_evidence command "stat $sock" "mode $sm"
            [ $((8#${sm:-0} & 8#002)) -ne 0 ] \
                && { fail "containerd socket world-writable"
                     remedy "chmod 660 $(_q "$sock")"; } \
                || ok "containerd socket permissions OK"
        fi
        local cfg="/etc/containerd/config.toml"
        [ -f "$cfg" ] && grep -q 'SystemdCgroup.*=.*true' "$cfg" 2>/dev/null \
            && ok "containerd: SystemdCgroup enabled" \
            || info "containerd: SystemdCgroup not confirmed in $cfg"
        ;;
    esac
}

_oci_container_checks() {
    local rt=$1
    local containers
    if ! containers=$("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null); then
        f_status error
        f_evidence command "$rt ps" "exit status not 0"
        warn "[$rt] Could not list the running containers: $rt ps failed"
        return
    fi
    [ -z "$containers" ] && { info "[$rt] No running containers"; return; }

    local priv=0 root=0 hostnet=0 mounts=0 caps=0 ns=0 envsec=0 unknown=0

    # Docker publishes ports with its own iptables rules, ahead of ufw and
    # firewalld: "ufw deny 8080" does not stop a published 8080. Rules in the
    # DOCKER-USER chain are the supported way to filter them
    local fw="" docker_user=false
    if [ "$rt" = "docker" ]; then
        grep -q '^Status: active' < <(ufw status 2>/dev/null) && fw=ufw
        [ -z "$fw" ] && systemctl is-active --quiet firewalld 2>/dev/null && fw=firewalld
        [ "$(iptables -S DOCKER-USER 2>/dev/null | grep -cv -- '-N DOCKER-USER\|-j RETURN$')" -gt 0 ] && docker_user=true
    fi

    while IFS=' ' read -r cid cname; do
        [ -z "$cid" ] && continue

        local is_priv
        if ! is_priv=$("$rt" inspect "$cid" --format '{{.HostConfig.Privileged}}' 2>/dev/null); then
            # Every answer below would be empty and read as a setting
            f_resource container "$cname"
            f_status error
            f_evidence command "$rt inspect $cname" "exit status not 0"
            warn "[$rt] Could not check $cname: $rt inspect failed"
            unknown=$((unknown+1))
            continue
        fi
        [ "$is_priv" = "true" ] && {
            f_resource container "$cname"
            f_evidence command "$rt inspect $cname" "HostConfig.Privileged=true"
            fail "[$rt] Privileged container: $cname  [CIS 5.4]"
            remedy "# Remove --privileged from $cname; use --cap-add for specific caps"
            priv=$((priv+1)); }

        local cuser
        cuser=$("$rt" inspect "$cid" --format '{{.Config.User}}' 2>/dev/null)
        # "0:1000" is root as well: the part after the colon is the group
        case ${cuser%%:*} in ""|root|0) true ;; *) false ;; esac && {
            f_resource container "$cname"
            f_evidence command "$rt inspect $cname" "Config.User=${cuser:-(empty)}"
            warn "[$rt] Running as root: $cname  [CIS 5.1]"
            remedy "# Add USER <nonroot> in the Dockerfile for $cname"
            root=$((root+1)); }

        local netmode
        netmode=$("$rt" inspect "$cid" --format '{{.HostConfig.NetworkMode}}' 2>/dev/null)
        [ "$netmode" = "host" ] && {
            f_resource container "$cname"
            f_evidence command "$rt inspect $cname" "HostConfig.NetworkMode=host"
            fail "[$rt] --network=host: $cname  [CIS 5.9]"
            remedy "# Use a bridge network instead of --network=host in $cname"
            hostnet=$((hostnet+1)); }

        local vols
        vols=$("$rt" inspect "$cid" --format '{{range .Mounts}}{{.Source}}|{{end}}' 2>/dev/null)
        IFS='|' read -ra volarr <<< "$vols"
        for vol in "${volarr[@]}"; do
            [ "$vol" = / ] || vol="${vol%/}"
            case "$vol" in
                "") ;;
                # The list of CIS 5.5, and the folders that hold docker.sock
                /|/boot|/dev|/etc|/lib|/proc|/sys|/usr|/run|/var/run|/var/run/docker.sock|/run/docker.sock|/run/podman|/root)
                    f_resource container "$cname"
                    f_evidence command "$rt inspect $cname" "Mounts: $vol"
                    fail "[$rt] $cname mounts sensitive path: $vol  [CIS 5.5]"
                    remedy "# Remove or restrict the $vol mount in $cname"
                    mounts=$((mounts+1)) ;;
            esac
        done

        # One inspect for the rest: capabilities, namespaces, security options,
        # environment and published ports, one "key=value" per line
        local cfg line cap bad_caps="" warn_caps="" sec_env="" pubs="" hports=""
        if ! cfg=$("$rt" inspect "$cid" --format '{{range .HostConfig.CapAdd}}cap={{.}}{{println}}{{end}}pid={{.HostConfig.PidMode}}{{println}}ipc={{.HostConfig.IpcMode}}{{println}}{{range .HostConfig.SecurityOpt}}sec={{.}}{{println}}{{end}}{{range .Config.Env}}env={{.}}{{println}}{{end}}{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}port={{.HostIp}} {{$p}} {{.HostPort}}{{println}}{{end}}{{end}}' 2>/dev/null); then
            f_resource container "$cname"
            f_status error
            f_evidence command "$rt inspect $cname" "exit status not 0"
            warn "[$rt] Could not check $cname: $rt inspect failed"
            unknown=$((unknown+1))
            continue
        fi
        while IFS= read -r line; do
            case $line in
                cap=*)
                    cap=${line#cap=}; cap=${cap#CAP_}
                    # Docker keeps NET_RAW by default, so cap_add NET_RAW adds nothing there
                    # (Podman's containers.conf default leaves it out)
                    [ "$rt" = docker ] && [ "$cap" = NET_RAW ] && continue
                    case $cap in
                        ALL|SYS_ADMIN|SYS_MODULE|SYS_RAWIO|SYS_PTRACE|DAC_READ_SEARCH) bad_caps+=" $cap" ;;
                        NET_ADMIN|NET_RAW|SYS_TIME|BPF|PERFMON|SYS_BOOT) warn_caps+=" $cap" ;;
                    esac ;;
                pid=host)
                    f_resource container "$cname"
                    f_evidence command "$rt inspect $cname" "HostConfig.PidMode=host"
                    fail "[$rt] $cname shares the host PID namespace (pid: host)  [CIS 5.15]"
                    remedy "# Remove pid: host from $cname"; ns=$((ns+1)) ;;
                ipc=host)
                    f_resource container "$cname"
                    f_evidence command "$rt inspect $cname" "HostConfig.IpcMode=host"
                    warn "[$rt] $cname shares the host IPC namespace (ipc: host)  [CIS 5.16]"
                    remedy "# Remove ipc: host from $cname"; ns=$((ns+1)) ;;
                sec=*seccomp*unconfined*)
                    f_resource container "$cname"
                    f_evidence command "$rt inspect $cname" "HostConfig.SecurityOpt: ${line#sec=}"
                    warn "[$rt] $cname runs without a seccomp profile  [CIS 5.21]"
                    remedy "# Remove security_opt seccomp=unconfined from $cname"; ns=$((ns+1)) ;;
                sec=*apparmor*unconfined*)
                    f_resource container "$cname"
                    f_evidence command "$rt inspect $cname" "HostConfig.SecurityOpt: ${line#sec=}"
                    warn "[$rt] $cname runs without AppArmor confinement  [CIS 5.1]"
                    remedy "# Remove security_opt apparmor=unconfined from $cname"; ns=$((ns+1)) ;;
                env=*)
                    # Names only, never values. *_FILE variables point at secrets
                    # files, which is the right way
                    line=${line#env=}
                    # Whole name segments: TOKEN, not TOKENIZERS_PARALLELISM
                    [[ "${line%%=*}" =~ (^|_)(PASSWORD|PASSWD|PASS|SECRET|TOKEN|APIKEY|API_KEY|PRIVATE_KEY|ACCESS_KEY|SECRET_KEY)(_|$) ]] || continue
                    [[ "${line%%=*}" == *_FILE ]] && continue
                    [ -n "${line#*=}" ] && sec_env+=" ${line%%=*}" ;;
                port=*)
                    line=${line#port=}
                    # "ADDRESS CONTAINER_PORT/PROTO HOST_PORT"
                    case ${line%% *} in ""|0.0.0.0|::)
                        line=${line#* }; pubs+=" ${line%% *}"
                        [[ "$line" != *" "?* ]] || hports+=" ${line##* }" ;;
                    esac ;;
            esac
        done <<< "$cfg"
        if [ -n "$bad_caps" ]; then
            f_resource container "$cname"
            f_evidence command "$rt inspect $cname" "HostConfig.CapAdd:$bad_caps$warn_caps"
            fail "[$rt] $cname adds capabilities that allow escaping to the host:$bad_caps  [CIS 5.3]"
            remedy "# Remove cap_add$bad_caps from $cname unless it truly needs them"; caps=$((caps+1))
        elif [ -n "$warn_caps" ]; then
            f_resource container "$cname"
            f_evidence command "$rt inspect $cname" "HostConfig.CapAdd:$warn_caps"
            warn "[$rt] $cname adds powerful capabilities:$warn_caps  [CIS 5.3]"
            remedy "# Keep only the capabilities $cname needs (VPN containers need NET_ADMIN)"; caps=$((caps+1))
        fi
        if [ -n "$sec_env" ]; then
            f_resource container "$cname"
            f_evidence_redacted command "$rt inspect $cname"
            warn "[$rt] Secrets in environment variables of $cname:$sec_env (readable via docker inspect)"
            remedy "# Use secrets files (*_FILE variables, docker secrets) for $cname"; envsec=$((envsec+1))
        fi
        if [ -n "$pubs" ]; then
            pubs=$(tr ' ' '\n' <<< "$pubs" | sort -u | grep . | tr '\n' ' ')
            if [ -n "$fw" ] && ! $docker_user; then
                hports=$(tr ' ' '\n' <<< "$hports" | sort -u | grep . | tr '\n' ' '); hports=${hports% }
                # One host port can be named as the exposed port; a list cannot
                case $hports in
                    ""|*" "*) f_resource container "$cname" ;;
                    *)        f_resource container_port "$cname:$hports" ;;
                esac
                f_evidence command "$rt inspect $cname" "NetworkSettings.Ports: ${pubs% }, on host port(s) ${hports:-unknown}"
                warn "[$rt] $cname publishes ${pubs% } on all interfaces — Docker's rules bypass $fw"
                remedy "# Bind to 127.0.0.1 (\"127.0.0.1:PORT:PORT\") if only a local proxy uses it, or filter in the DOCKER-USER chain. Rules there see the port of the container, not the published one: match the published one with -m conntrack --ctorigdstport PORT"
            else
                info "[$rt] $cname publishes ${pubs% } on all interfaces"
            fi
        fi

        if [ "$rt" = "docker" ] || [ "$rt" = "nerdctl" ]; then
            local memlimit
            memlimit=$("$rt" inspect "$cid" --format '{{.HostConfig.Memory}}' 2>/dev/null)
            [ "${memlimit:-0}" -eq 0 ] && {
                f_resource container "$cname"
                f_evidence command "$rt inspect $cname" "HostConfig.Memory=0"
                warn "[$rt] No memory limit: $cname  [CIS 5.10]"
                remedy "# Look at its use over a busy period (docker stats), then add --memory with a value well above the peak to $cname: the kernel stops a container that needs more"; }
        fi

    done <<< "$containers"

    # "No container ..." is only true when every container could be read
    [ "$unknown" -eq 0 ] || return 0
    [ "$priv"    -eq 0 ] && ok "[$rt] No privileged containers"
    [ "$root"    -eq 0 ] && ok "[$rt] No containers running as root"
    [ "$hostnet" -eq 0 ] && ok "[$rt] No containers on host network"
    [ "$mounts"  -eq 0 ] && ok "[$rt] No sensitive host paths mounted"
    [ "$caps"    -eq 0 ] && ok "[$rt] No containers with added dangerous capabilities"
    [ "$ns"      -eq 0 ] && ok "[$rt] No host PID/IPC namespaces, seccomp and AppArmor active"
    [ "$envsec"  -eq 0 ] && ok "[$rt] No secrets in container environment variables"
    [ -n "$fw" ] && $docker_user && info "[$rt] DOCKER-USER chain has rules — make sure they cover the published ports"
    return 0
}

# SSHole (CVE-2026-123158) inside running containers: Alpine images are the
# usual home of a musl sshd without PAM, and a patched host does not fix them.
# Only containers with a running sshd are looked into (lib/checks/ssh.sh)
_oci_sshole_checks() {
    local rt=$1 cid cname n=0
    [ "${SSHOLE_SCAN_CONTAINERS:-true}" = "true" ] || return 0
    # shellcheck source=/dev/null
    declare -F _ssh_sshole_check >/dev/null || source "$ANZEN_DIR/lib/checks/ssh.sh"
    while IFS=' ' read -r cid cname; do
        [ -z "$cid" ] && continue
        grep -q 'sshd' < <("$rt" top "$cid" 2>/dev/null) || continue
        n=$((n + 1))
        _SSHOLE_RT=$rt _SSHOLE_CTR=$cid _ssh_sshole_check "$cname"
    done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    [ "$n" -gt 0 ] && info "[$rt] Containers running an SSH server: $n"
    return 0
}

