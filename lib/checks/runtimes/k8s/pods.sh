#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/k8s/pods.sh — settings of the running pods, per workload
# shellcheck disable=SC2034  # "seen" is read by _k8s_none and _k8s_scanned in k8s.sh

# One line per container; the same for all three lists of a pod
_K8S_TPL_CONTAINER='{{"\t"}}{{printf "%q" .image}}{{"\t"}}{{with .securityContext}}{{.privileged}}{{"\t"}}{{.allowPrivilegeEscalation}}{{"\t"}}{{.runAsNonRoot}}{{"\t"}}{{.runAsUser}}{{"\t"}}{{with .seccompProfile}}{{.type}}{{end}}{{"\t"}}{{with .capabilities}}{{range .add}}{{printf "%q" .}} {{end}}{{end}}{{else}}{{"\t\t\t\t\t"}}{{end}}{{"\t"}}{{with .resources}}{{with .limits}}{{.memory}}{{end}}{{end}}{{"\t"}}{{range .envFrom}}{{with .secretRef}}{{printf "%q" .name}} {{end}}{{end}}'
# Secrets in "env" of the normal containers have an older check in k8s.sh
_K8S_TPL_ENV='{{range .env}}{{with .valueFrom}}{{with .secretKeyRef}}{{printf "%q" .name}} {{end}}{{end}}{{end}}'
_K8S_TPL_PODS='{{range .items}}P{{"\t"}}{{.metadata.namespace}}{{"\t"}}{{.metadata.name}}{{"\t"}}{{range .metadata.ownerReferences}}{{if .controller}}{{printf "%q" .kind}}/{{printf "%q" .name}}{{end}}{{end}}{{"\t"}}{{with .metadata.labels}}{{with index . "rollouts-pod-template-hash"}}R:{{.}}{{else}}{{with index . "pod-template-hash"}}{{.}}{{end}}{{end}}{{end}}{{"\t"}}{{.spec.hostNetwork}}{{"\t"}}{{.spec.hostPID}}{{"\t"}}{{.spec.hostIPC}}{{"\t"}}{{with .spec.resources}}{{with .limits}}{{.memory}}{{end}}{{end}}{{"\t"}}{{with .spec.securityContext}}{{.runAsNonRoot}}{{"\t"}}{{.runAsUser}}{{"\t"}}{{with .seccompProfile}}{{.type}}{{end}}{{end}}{{"\n"}}{{range .spec.containers}}C'$_K8S_TPL_CONTAINER'{{"\n"}}{{end}}{{range .spec.initContainers}}I'$_K8S_TPL_CONTAINER$_K8S_TPL_ENV'{{"\n"}}{{end}}{{range .spec.ephemeralContainers}}E'$_K8S_TPL_CONTAINER$_K8S_TPL_ENV'{{"\n"}}{{end}}{{range .spec.volumes}}{{with .hostPath}}V{{"\t"}}{{printf "%q" .path}}{{"\n"}}{{end}}{{end}}{{end}}'

# _k8s_pod_scan — pod records on stdin; 200 replicas give one line, because the
# name is the workload that owns the pod:
#   KIND  NAMESPACE  WORKLOAD  VALUES
_k8s_pod_scan() {
    awk -F'\t' '
        function unq(s) { gsub(/^"|"$/, "", s); return s }
        function add(kind, value,    k) {
            k = kind "\t" ns "\t" workload
            if (!(k in values)) { order[++n] = k; values[k] = "" }
            if (value != "" && index(", " values[k] ", ", ", " value ", ") == 0)
                values[k] = values[k] (values[k] == "" ? "" : ", ") value
        }
        $1 == "" { next }
        { for (i = 1; i <= NF; i++) if ($i == "<no value>") $i = "" }
        $1 == "P" {
            ns = $2; pod = $3; hash = $5; rollout = sub(/^R:/, "", hash)
            i = index($4, "\"/\"")
            kind = unq(substr($4, 1, i)); name = unq(substr($4, i + 2))
            # ReplicaSet of a Deployment or an Argo Rollout: its name ends with the template hash.
            # Job of a CronJob: ends with the scheduled minute.
            # Static pod: "etcd-NODE", owned by the node
            if (kind == "ReplicaSet" && hash != "" && length(name) > length(hash) + 1 && \
                substr(name, length(name) - length(hash)) == "-" hash) {
                kind = rollout ? "Rollout" : "Deployment"; name = substr(name, 1, length(name) - length(hash) - 1)
            } else if (kind == "Job" && name ~ /-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]$/) {
                kind = "CronJob"; name = substr(name, 1, length(name) - 9)
            } else if (kind == "Node") {
                kind = "StaticPod"
                name = index(pod, "-" name) ? substr(pod, 1, index(pod, "-" name) - 1) : pod
            } else if (kind == "") { kind = "Pod"; name = pod }
            workload = kind "/" name
            if ($6 == "true") add("host_network", "")
            if ($7 == "true") add("host_pid", "")
            if ($8 == "true") add("host_ipc", "")
            memory = $9; nonroot = $10; user = $11; seccomp = $12
            next
        }
        $1 == "V" {
            path = unq($2)
            gsub(/\/(\.?\/)+/, "/", path); sub(/\/\.$/, "/", path)
            if (length(path) > 1) sub(/\/$/, "", path)
            real = path; sub(/^\/var\/run(\/|$)/, "/run/", real)
            if (length(real) > 1) sub(/\/$/, "", real)
            # The socket itself, or a directory that holds it
            if (real ~ /\/(docker|containerd|crio|cri-dockerd|dockershim|podman)\.sock$/ || \
                real ~ /^\/(run(\/(containerd|crio|docker|podman|k3s|k3s\/containerd))?)?$/) add("runtime_socket", path)
            else if (real ~ /^\/(etc|root|home|boot|proc|sys|dev|usr|bin|sbin|lib|lib64|opt|var|var\/lib)$/ || \
                real ~ /^\/(etc|root|boot|proc|sys|dev|usr|var\/lib\/(kubelet|etcd|docker|containerd|containers|rancher))\//  || \
                real ~ /^\/var\/lib\/(kubelet|etcd|docker|containerd|containers|rancher)$/) add("host_path_sensitive", path)
            else add("host_path", path)
            next
        }
        {
            image = unq($2)
            if ($3 == "true") add("privileged", "")
            if ($4 != "false") add("privilege_escalation", "")
            nr = $5 != "" ? $5 : nonroot
            uid = $6 != "" ? $6 : user
            if ((uid != "" && uid + 0 == 0) || (nr != "true" && uid == "")) add("root", "")
            sc = $7 != "" ? $7 : seccomp
            if (sc == "" || sc == "Unconfined") add("seccomp", "")
            c = split($8, caps, " ")
            for (i = 1; i <= c; i++) {
                cap = toupper(unq(caps[i])); sub(/^CAP_/, "", cap)
                if (cap ~ /^(ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO|SYS_BOOT|NET_ADMIN|DAC_READ_SEARCH|BPF|PERFMON|MAC_ADMIN|MAC_OVERRIDE|SYSLOG)$/) add("capability_dangerous", cap)
                else if (cap != "NET_BIND_SERVICE" && cap != "") add("capability", cap)
            }
            c = split($10, names, " ")
            for (i = 1; i <= c; i++) add("secrets_in_env", unq(names[i]))
            # An ephemeral container cannot have limits
            if ($1 != "E" && $9 == "" && memory == "") add("memory_limit", "")
            if (index(image, "@sha256:")) next
            tag = image; sub(/^.*\//, "", tag)
            if (!index(tag, ":") || tag ~ /:latest$/) add("image_latest", image)
            else add("image_digest", image)
        }
        END { for (i = 1; i <= n; i++) print order[i] "\t" values[order[i]]; print "end" }
    ' | tr '\\' '%'
}

_k8s_pod_checks() {
    _k8s_get "the security settings of pods" k8s.pods.read pods --all-namespaces \
        -o go-template="$_K8S_TPL_PODS" || return 0

    local -A seen=() system=() grouped=() count=()
    local kind ns workload values text
    while IFS=$'\t' read -r kind ns workload values; do
        [ "$kind" = end ] && { seen[end]=1; continue; }
        # Parts of the cluster itself need the host: shown by name below
        if [ "$ns" = kube-system ]; then
            case "$kind" in
                host_*|privileged|runtime_socket|capability_dangerous)
                    [ "$kind" = host_path ] && continue
                    system[$workload]+="${system[$workload]:+, }${kind//_/ }" ;;
            esac
            continue
        fi
        seen[$kind]=1
        case "$kind" in
            # Reported per pod by the older checks
            privileged|host_network|host_pid) continue ;;
            host_ipc|runtime_socket|host_path_sensitive|host_path|capability_dangerous|capability|secrets_in_env)
                _k8s_f "k8s.pods.$kind" k8s.workload "$ns/$workload"
                f_evidence api "kubectl get pods" "${values:-hostIPC: true}" ;;
            *)
                count["$kind $ns"]=$(( ${count["$kind $ns"]:-0} + 1 ))
                # A remedy over 128 KB does not fit into one variable of awk
                [ "${count["$kind $ns"]}" -gt 50 ] ||
                    grouped["$kind $ns"]+="${grouped["$kind $ns"]:+, }$workload"
                continue ;;
        esac
        case "$kind" in
            host_ipc) fail "[k8s] $ns/$workload uses hostIPC"
                remedy "# Remove hostIPC: true from the pod template" ;;
            runtime_socket) fail "[k8s] $ns/$workload can reach the container runtime socket: $values"
                remedy "# Remove the hostPath volume: this socket gives root on the node" ;;
            host_path_sensitive) fail "[k8s] $ns/$workload mounts sensitive host paths: $values"
                remedy "# Remove the hostPath volume, or mount only the files that are needed, read-only" ;;
            host_path) warn "[k8s] $ns/$workload mounts host paths: $values"
                remedy "# Use a PersistentVolumeClaim, configMap or emptyDir instead of hostPath" ;;
            capability_dangerous) fail "[k8s] $ns/$workload adds dangerous capabilities: $values"
                remedy "# Remove them from securityContext.capabilities.add" ;;
            secrets_in_env) warn "[k8s] $ns/$workload has secrets as env vars (envFrom, or in an init container): $values"
                remedy "# Mount the secrets as volumes instead of env vars" ;;
            capability) warn "[k8s] $ns/$workload adds capabilities: $values"
                remedy "# Drop ALL and add only what the program needs" ;;
        esac
    done < <(_k8s_pod_scan <<< "$_K8S_OUT")
    _k8s_scanned k8s.pods.read pods

    # One finding per namespace. The count is not part of the finding ID, the
    # names are in the remedy
    while IFS= read -r text; do
        [ -n "$text" ] || continue
        kind=${text%% *} ns=${text#* }
        [ "${count[$text]}" -le 50 ] || grouped[$text]+=" and $(( ${count[$text]} - 50 )) more"
        _k8s_f "k8s.pods.$kind" k8s.namespace "$ns"
        f_evidence api "kubectl get pods" "${grouped[$text]}"
        values="(${count[$text]} workloads)"
        case "$kind" in
            privilege_escalation) warn "[k8s] allowPrivilegeEscalation is not false in namespace $ns $values"
                remedy "# Set securityContext.allowPrivilegeEscalation: false in: ${grouped[$text]}" ;;
            root) warn "[k8s] Containers may run as root in namespace $ns $values"
                remedy "# Set runAsNonRoot: true, or a runAsUser above 0, in: ${grouped[$text]}" ;;
            seccomp) warn "[k8s] No seccomp profile in namespace $ns $values"
                remedy "# Set securityContext.seccompProfile.type: RuntimeDefault in: ${grouped[$text]}" ;;
            memory_limit) warn "[k8s] No memory limit in namespace $ns $values"
                remedy "# Set resources.limits.memory in: ${grouped[$text]}" ;;
            image_latest) warn "[k8s] Images without a fixed version (latest or no tag) in namespace $ns $values"
                remedy "# Name a version or a digest in: ${grouped[$text]}" ;;
            image_digest) f_status manual
                info "[k8s] Images with a tag but no digest in namespace $ns $values"
                remedy "# A tag can be moved to another image. Name the digest in: ${grouped[$text]}" ;;
        esac
    done < <(printf '%s\n' "${!grouped[@]}" | sort)

    if [ "${#system[@]}" -gt 0 ]; then
        text=$(for workload in "${!system[@]}"; do printf '%s (%s)\n' "$workload" "${system[$workload]}"; done | sort | paste -sd';' - | sed 's/;/; /g')
        _k8s_f k8s.pods.kube_system k8s.namespace kube-system
        f_evidence api "kubectl get pods -n kube-system" "$text"; f_status manual
        info "[k8s] kube-system workloads with access to the host, compare them with your installation: $text"
    fi

    $_K8S_ENV_OK && _k8s_none pods secrets_in_env "No secrets exposed as environment variables"
    _k8s_none pods host_ipc "No workloads using hostIPC (outside kube-system)"
    _k8s_none pods runtime_socket "No workload can reach the container runtime socket (outside kube-system)"
    _k8s_none pods host_path_sensitive "No sensitive host paths mounted (outside kube-system)"
    _k8s_none pods host_path "No other host paths mounted (outside kube-system)"
    _k8s_none pods capability_dangerous "No dangerous capabilities added (outside kube-system)"
    _k8s_none pods capability "No other capabilities added (outside kube-system)"
    _k8s_none pods privilege_escalation "allowPrivilegeEscalation is false everywhere (outside kube-system)"
    _k8s_none pods root "No containers that may run as root (outside kube-system)"
    _k8s_none pods seccomp "All workloads have a seccomp profile (outside kube-system)"
    _k8s_none pods memory_limit "All workloads have a memory limit (outside kube-system)"
    _k8s_none pods image_latest "All images name a version (outside kube-system)"
}
