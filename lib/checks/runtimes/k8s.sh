#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/k8s.sh — Kubernetes cluster security checks

for _k8s_file in "${BASH_SOURCE[0]%.sh}"/{rbac,pods,network,control_plane}.sh; do
    # shellcheck source=/dev/null
    source "$_k8s_file"
done
unset _k8s_file

# lib/finding.sh gives these a body; without it a check still has to run
if ! declare -F f_check >/dev/null; then
    f_check() { :; }; f_resource() { :; }; f_asset() { :; }; f_evidence() { :; }; f_status() { :; }
fi

# _k8s_cluster — name of the cluster for the reports: the context, or the
# cluster of the kubeconfig, or "unnamed" (a login from inside a pod has neither)
_k8s_cluster() {
    local name
    name=$(kubectl config current-context 2>/dev/null) || name=""
    [ -n "$name" ] || name=$(kubectl config view --minify -o jsonpath='{.clusters[0].name}' 2>/dev/null) || name=""
    name=$(tr -d '[:cntrl:]' <<< "$name")
    printf '%s' "${name:-unnamed}"
}

# _k8s_f CHECK_ID RESOURCE_TYPE NAME — describe the next finding
_k8s_f() { f_check "$1"; f_asset "cluster/$_K8S_CLUSTER"; f_resource "$2" "$3"; }

# _k8s_pass CHECK_ID MESSAGE — OK for the whole cluster
_k8s_pass() { _k8s_f "$1" k8s.cluster "$_K8S_CLUSTER"; ok "[k8s] $2"; }

# _k8s_none GROUP KIND MESSAGE — OK when no finding of KIND is in the caller's
# list "seen", and only when the scan ran to its end
_k8s_none() { [ -n "${seen[$2]:-}" ] || [ -z "${seen[end]:-}" ] || _k8s_pass "k8s.$1.$2" "$3"; }

# _k8s_scanned CHECK_ID WHAT — an awk that fails gives an empty list, not a pass
_k8s_scanned() {
    [ -n "${seen[end]:-}" ] && return 0
    _k8s_f "$1" k8s.cluster "$_K8S_CLUSTER"; f_status error
    warn "[k8s] Could not evaluate $2: awk failed"
}

# _k8s_ref NS/NAME or NAME — as quoted kubectl arguments
_k8s_ref() {
    if [[ "$1" == */* ]]; then printf '%s -n %s' "$(_q "${1#*/}")" "$(_q "${1%%/*}")"
    else _q "$1"; fi
}

# _k8s_get WHAT CHECK_ID RESOURCE KUBECTL_ARGS... — `kubectl get RESOURCE ARGS` into
# _K8S_OUT. When kubectl fails (RBAC denies it, timeout), it records that WHAT
# could not be checked and returns 1: an empty answer must never read as OK
_k8s_get() {
    local what=$1 check=$2 resource=$3; shift 3
    if _K8S_OUT=$(kubectl get "$resource" "$@" 2>/dev/null); then return 0; fi
    _K8S_OUT=""
    _k8s_f "$check" k8s.cluster "$_K8S_CLUSTER"; f_status error
    warn "[k8s] Could not check $what: kubectl get $resource failed"
    remedy "# Run the audit with a read-only cluster role; test it with: kubectl auth can-i list $resource --all-namespaces"
    return 1
}

# _k8s_anon_status — HTTP status of /api without any credentials, or empty when
# it cannot be asked. kubectl always sends the ones from kubeconfig, so curl
# (-q: no .curlrc) asks; -k is fine because nothing secret is sent
_k8s_anon_status() {
    local server code
    server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null)
    [[ "$server" == https://* ]] || return 0
    command -v curl &>/dev/null || return 0
    code=$(curl -q -sk -o /dev/null -w '%{http_code}' --max-time 10 "${server%/}/api" 2>/dev/null)
    [[ "$code" =~ ^[1-5][0-9][0-9]$ ]] && printf '%s' "$code"
    return 0
}

# _k8s_etcd_encrypted — succeeds only when encryption at rest is seen to be on;
# 2 when nothing shows it (managed cluster, k3s, no rights)
_k8s_etcd_encrypted() {
    local type pods
    # OpenShift: "identity" and an empty type both mean not encrypted
    type=$(kubectl get apiservers.config.openshift.io cluster \
        -o jsonpath='{.spec.encryption.type}' 2>/dev/null) || type=""
    [ -n "$type" ] && [ "$type" != "identity" ] && return 0
    # kubeadm: one line per API server pod, and every one needs the flag
    pods=$(kubectl get pods -n kube-system -l component=kube-apiserver \
        -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.containers[*].command}{" "}{.spec.containers[*].args}{"\n"}{end}' \
        2>/dev/null) || return 2
    [ -n "$pods" ] || [ -n "$type" ] || return 2
    [ -n "$pods" ] || return 1
    ! grep -qvE -- '--encryption-provider-config[="]' <<< "$pods"
}

_k8s_checks() {
    local _K8S_OUT="" _K8S_CLUSTER _K8S_ADMIN_OK=false _K8S_ENV_OK=false
    _K8S_CLUSTER=$(_k8s_cluster)

    # ── API server access ─────────────────────────────────────────────────────
    case "$(_k8s_anon_status)" in
        200)
            _k8s_f k8s.api.anonymous_access k8s.cluster "$_K8S_CLUSTER"
            warn "[k8s] API server responds to unauthenticated requests"
            remedy "# Find what lets them in: kubectl get clusterrolebindings,rolebindings -A -o wide | grep -E 'anonymous|unauthenticated', or AlwaysAllow in --authorization-mode. Save that binding (kubectl get clusterrolebinding NAME -o yaml > FILE), delete it, then check that curl -k https://SERVER:6443/api gives 401 or 403. Do not set --anonymous-auth=false on kubeadm: its health checks send no login, so the kubelet would restart the API server again and again" ;;
        401)
            _k8s_pass k8s.api.anonymous_access "API server requires authentication" ;;
        403)
            # The Kubernetes default: anonymous requests pass authentication
            # and RBAC refuses them
            _k8s_f k8s.api.anonymous_access k8s.cluster "$_K8S_CLUSTER"
            info "[k8s] API server accepts anonymous requests, RBAC denies them /api" ;;
        *)
            _k8s_f k8s.api.anonymous_access k8s.cluster "$_K8S_CLUSTER"; f_status error
            warn "[k8s] Could not check anonymous access to the API server"
            remedy "# Needs curl and a kubeconfig with an https server address that answers from this host" ;;
    esac

    # ── RBAC: cluster-admin bindings outside kube-system ─────────────────────
    local binding subjects found
    if _k8s_get "cluster-admin bindings" k8s.rbac.cluster_admin_binding clusterrolebindings \
        -o go-template='{{range .items}}{{if eq .roleRef.name "cluster-admin"}}{{printf "%q" .metadata.name}}{{"\t"}}{{range .subjects}}{{.kind}}/{{printf "%q" .name}} {{end}}{{"\n"}}{{end}}{{end}}'
    then
        # A real byte: BusyBox sed does not know \x01
        local mark=$'\001'
        # Names may hold a newline or a tab: quoted by the template, and the
        # escape is shown as "%", which no binding name can hold
        _K8S_OUT=$(sed "s/\\\\\\\\/$mark/g; s/\\\\\"/%/g; s/\"//g; s/\\\\/%/g; s/$mark/\\\\/g" <<< "$_K8S_OUT")
        found=false
        while IFS=$'\t' read -r binding subjects; do
            [ -z "$binding" ] && continue
            # Ignore built-in system bindings
            case "$binding" in
                cluster-admin|system:masters|kubeadm:cluster-admins) continue ;;
            esac
            found=true
            _k8s_f k8s.rbac.cluster_admin_binding k8s.clusterrolebinding "$binding"
            f_evidence api "kubectl get clusterrolebindings" "$subjects"
            warn "[k8s] cluster-admin binding: $binding ($subjects)"
            if [[ "$binding" == *%* ]]; then remedy "# Its name holds control characters: find it with kubectl get clusterrolebindings -o json"
            else remedy "kubectl get clusterrolebinding $(_q "$binding") -o yaml > $(_q "$binding.yaml") && kubectl delete clusterrolebinding $(_q "$binding")  # review first: whoever it names loses all rights, so check that another admin login works. Undo: kubectl replace --force -f with the saved file"; fi
        done <<< "$_K8S_OUT"
        # OK comes from k8s/rbac.sh, when the other bindings give none either
        $found || _K8S_ADMIN_OK=true
    fi

    # ── Privileged / host-network pods ────────────────────────────────────────
    local priv_pods hostnet_pods hostpid_pods

    if _k8s_get "privileged pods" k8s.pods.privileged pods --all-namespaces \
        -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{range .spec.containers[*]}{.securityContext.privileged}{" "}{end}{range .spec.initContainers[*]}{.securityContext.privileged}{" "}{end}{range .spec.ephemeralContainers[*]}{.securityContext.privileged}{" "}{end}{"\n"}{end}'
    then
        # After the tab: a pod or namespace can be named "truenas"
        priv_pods=$(grep -v "^kube-system/" <<< "$_K8S_OUT" | grep $'\t.*true' || true)
        if [ -n "$priv_pods" ]; then
            while IFS=$'\t' read -r pod _; do
                [ -z "$pod" ] && continue
                _k8s_f k8s.pods.privileged k8s.pod "$pod"
                f_evidence api "kubectl get pods" "securityContext.privileged: true"
                fail "[k8s] Privileged pod: $pod  [CIS 5.2.1]"
                remedy "# Remove securityContext.privileged: true from $pod"
            done <<< "$priv_pods"
        else
            _k8s_pass k8s.pods.privileged "No privileged pods (outside kube-system)"
        fi
    fi

    if _k8s_get "pods using hostNetwork" k8s.pods.host_network pods --all-namespaces \
        -o jsonpath='{range .items[?(@.spec.hostNetwork==true)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
    then
        hostnet_pods=$(grep -v "^kube-system/" <<< "$_K8S_OUT" || true)
        if [ -n "$hostnet_pods" ]; then
            while IFS= read -r pod; do
                [ -z "$pod" ] && continue
                _k8s_f k8s.pods.host_network k8s.pod "$pod"
                f_evidence api "kubectl get pods" "hostNetwork: true"
                fail "[k8s] Pod uses hostNetwork: $pod  [CIS 5.2.4]"
                remedy "# Remove hostNetwork: true from $pod spec"
            done <<< "$hostnet_pods"
        else
            _k8s_pass k8s.pods.host_network "No pods using hostNetwork (outside kube-system)"
        fi
    fi

    if _k8s_get "pods using hostPID" k8s.pods.host_pid pods --all-namespaces \
        -o jsonpath='{range .items[?(@.spec.hostPID==true)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
    then
        hostpid_pods=$(grep -v "^kube-system/" <<< "$_K8S_OUT" || true)
        if [ -n "$hostpid_pods" ]; then
            while IFS= read -r pod; do
                [ -z "$pod" ] && continue
                _k8s_f k8s.pods.host_pid k8s.pod "$pod"
                f_evidence api "kubectl get pods" "hostPID: true"
                fail "[k8s] Pod uses hostPID: $pod  [CIS 5.2.2]"
                remedy "# Remove hostPID: true from $pod spec"
            done <<< "$hostpid_pods"
        else
            _k8s_pass k8s.pods.host_pid "No pods using hostPID (outside kube-system)"
        fi
    fi

    # ── Secrets mounted as env vars ───────────────────────────────────────────
    local env_secrets
    if _k8s_get "secrets in environment variables" k8s.pods.secrets_in_env pods --all-namespaces \
        -o go-template='{{range .items}}{{.metadata.namespace}}/{{.metadata.name}}{{"\t"}}{{range .spec.containers}}{{range .env}}{{with .valueFrom}}{{with .secretKeyRef}}{{printf "%q" .name}}{{end}}{{end}} {{end}}{{end}}{{"\n"}}{{end}}'
    then
        _K8S_OUT=$(tr '\\' '%' <<< "$_K8S_OUT" | tr -d '"')
        env_secrets=$(grep -v $'\t *$' <<< "$_K8S_OUT" | grep -v "^kube-system/" || true)
        if [ -n "$env_secrets" ]; then
            while IFS=$'\t' read -r pod secrets; do
                [ -z "$pod" ] && continue
                _k8s_f k8s.pods.secrets_in_env k8s.pod "$pod"
                f_evidence api "kubectl get pods" "names of the secrets: $secrets"
                warn "[k8s] Secrets as env vars in $pod: $secrets  [CIS 5.4.1]"
                remedy "# Mount secrets as volumes instead of env vars in $pod"
            done <<< "$env_secrets"
        else
            # OK comes from k8s/pods.sh, which reads envFrom and init containers
            _K8S_ENV_OK=true
        fi
    fi

    # ── Default service account token automount ───────────────────────────────
    # An unset field means the token is mounted
    local automount_ns ns
    if _k8s_get "default service account token automount" k8s.service_accounts.default_token serviceaccounts --all-namespaces \
        --field-selector metadata.name=default \
        -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.automountServiceAccountToken}{"\n"}{end}'
    then
        automount_ns=$(awk -F'\t' '$1 != "" && $1 != "kube-system" && $2 != "false" { print $1 }' <<< "$_K8S_OUT")
        if [ -n "$automount_ns" ]; then
            while IFS= read -r ns; do
                [ -z "$ns" ] && continue
                _k8s_f k8s.service_accounts.default_token k8s.serviceaccount "$ns/default"
                f_evidence api "kubectl get serviceaccounts" "automountServiceAccountToken is not false"
                warn "[k8s] Default SA token automount enabled in namespace: $ns  [CIS 5.1.6]"
                remedy "kubectl patch serviceaccount default -n $(_q "$ns") -p '{\"automountServiceAccountToken\": false}'  # first give each pod that uses the API its own service account: with the default one it fails at its next start. Find them: kubectl get pods -n $(_q "$ns") -o custom-columns=POD:.metadata.name,ACCOUNT:.spec.serviceAccountName"
            done <<< "$automount_ns"
        else
            _k8s_pass k8s.service_accounts.default_token "Default SA token automount disabled in all namespaces"
        fi
    fi

    # ── Network policies ──────────────────────────────────────────────────────
    local netpol_ns
    if _k8s_get "network policies" k8s.namespaces.network_policy networkpolicies --all-namespaces \
        -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}'
    then
        netpol_ns=$_K8S_OUT
        if _k8s_get "namespaces without a network policy" k8s.namespaces.network_policy namespaces \
            -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
        then
            found=false
            while IFS= read -r ns; do
                case "$ns" in ""|kube-system|kube-public|kube-node-lease) continue ;; esac
                grep -qxF -- "$ns" <<< "$netpol_ns" && continue
                found=true
                _k8s_f k8s.namespaces.network_policy k8s.namespace "$ns"
                warn "[k8s] No NetworkPolicy in namespace: $ns  [CIS 5.3.2]"
                remedy "# In namespace $ns: first add policies that allow the traffic the pods need (DNS on port 53 too), then a default-deny NetworkPolicy, which cuts everything else"
            done <<< "$_K8S_OUT"
            $found || _k8s_pass k8s.namespaces.network_policy "All namespaces have NetworkPolicy defined"
        fi
    fi

    # ── Pod Security Standards (PSA) ──────────────────────────────────────────
    local no_pss_ns
    if _k8s_get "Pod Security Standard labels" k8s.namespaces.pod_security namespaces \
        -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.labels}{"\n"}{end}'
    then
        no_pss_ns=$(grep -vE $'^(kube-system|kube-public|kube-node-lease)\t' <<< "$_K8S_OUT" \
            | grep -v "pod-security.kubernetes.io" || true)
        if [ -n "$no_pss_ns" ]; then
            while IFS=$'\t' read -r ns _; do
                [ -z "$ns" ] && continue
                _k8s_f k8s.namespaces.pod_security k8s.namespace "$ns"
                warn "[k8s] No Pod Security Standard label on namespace: $ns  [CIS 5.2]"
                remedy "kubectl label --dry-run=server namespace $(_q "$ns") pod-security.kubernetes.io/enforce=baseline  # changes nothing and lists the pods that break the rule. Fix them first, then run it without --dry-run=server: new pods that break the rule are refused"
            done <<< "$no_pss_ns"
        else
            _k8s_pass k8s.namespaces.pod_security "All namespaces have Pod Security Standard labels"
        fi
    fi

    # ── etcd encryption ───────────────────────────────────────────────────────
    # Not seen (managed cluster, no rights) also reads as "not confirmed"
    local etcd=0
    _k8s_etcd_encrypted || etcd=$?
    if [ "$etcd" -eq 0 ]; then
        _k8s_pass k8s.etcd.encryption_at_rest "etcd encryption provider configured"
    else
        _k8s_f k8s.etcd.encryption_at_rest k8s.cluster "$_K8S_CLUSTER"
        [ "$etcd" -ne 2 ] || f_status manual
        warn "[k8s] etcd encryption at rest not confirmed  [CIS 1.2.31]"
        remedy "# Keep a copy of the key and of kube-apiserver.yaml outside /etc/kubernetes/manifests. Then, one control plane node at a time, mount the same key file, set --encryption-provider-config and wait until kubectl get nodes answers: with a wrong path or file the API server does not start. Last, write the old secrets again: kubectl get secrets -A -o json | kubectl replace -f -"
    fi

    _k8s_rbac_checks
    _k8s_pod_checks
    _k8s_network_checks
    _k8s_control_plane_checks
}
