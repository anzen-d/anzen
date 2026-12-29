#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/k8s.sh — Kubernetes cluster security checks

# _k8s_get WHAT RESOURCE KUBECTL_ARGS... — `kubectl get RESOURCE ARGS` into
# _K8S_OUT. When kubectl fails (RBAC denies it, timeout), it records that WHAT
# could not be checked and returns 1: an empty answer must never read as OK
_k8s_get() {
    local what=$1 resource=$2; shift 2
    if _K8S_OUT=$(kubectl get "$resource" "$@" 2>/dev/null); then return 0; fi
    _K8S_OUT=""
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

# _k8s_etcd_encrypted — succeeds only when encryption at rest is seen to be on
_k8s_etcd_encrypted() {
    local type pods
    # OpenShift: "identity" and an empty type both mean not encrypted
    type=$(kubectl get apiservers.config.openshift.io cluster \
        -o jsonpath='{.spec.encryption.type}' 2>/dev/null) || type=""
    [ -n "$type" ] && [ "$type" != "identity" ] && return 0
    # kubeadm: one line per API server pod, and every one needs the flag
    pods=$(kubectl get pods -n kube-system -l component=kube-apiserver \
        -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.containers[*].command}{" "}{.spec.containers[*].args}{"\n"}{end}' \
        2>/dev/null) || return 1
    [ -n "$pods" ] || return 1
    ! grep -qvE -- '--encryption-provider-config[="]' <<< "$pods"
}

_k8s_checks() {
    local _K8S_OUT=""

    # ── API server access ─────────────────────────────────────────────────────
    case "$(_k8s_anon_status)" in
        200)
            warn "[k8s] API server responds to unauthenticated requests"
            remedy "# Set --anonymous-auth=false in kube-apiserver manifest" ;;
        401)
            ok "[k8s] API server requires authentication" ;;
        403)
            # The Kubernetes default: anonymous requests pass authentication
            # and RBAC refuses them
            info "[k8s] API server accepts anonymous requests, RBAC denies them /api" ;;
        *)
            warn "[k8s] Could not check anonymous access to the API server"
            remedy "# Needs curl and a kubeconfig with an https server address that answers from this host" ;;
    esac

    # ── RBAC: cluster-admin bindings outside kube-system ─────────────────────
    local binding subjects found
    if _k8s_get "cluster-admin bindings" clusterrolebindings \
        -o jsonpath='{range .items[?(@.roleRef.name=="cluster-admin")]}{.metadata.name}{"\t"}{range .subjects[*]}{.kind}/{.name}{" "}{end}{"\n"}{end}'
    then
        found=false
        while IFS=$'\t' read -r binding subjects; do
            [ -z "$binding" ] && continue
            # Ignore built-in system bindings
            case "$binding" in
                cluster-admin|system:masters|kubeadm:cluster-admins) continue ;;
            esac
            found=true
            warn "[k8s] cluster-admin binding: $binding ($subjects)"
            remedy "kubectl delete clusterrolebinding $(_q "$binding")  # review first"
        done <<< "$_K8S_OUT"
        $found || ok "[k8s] No unexpected cluster-admin bindings"
    fi

    # ── Privileged / host-network pods ────────────────────────────────────────
    local priv_pods hostnet_pods hostpid_pods

    if _k8s_get "privileged pods" pods --all-namespaces \
        -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{range .spec.containers[*]}{.securityContext.privileged}{" "}{end}{"\n"}{end}'
    then
        priv_pods=$(grep -v "^kube-system/" <<< "$_K8S_OUT" | grep "true" || true)
        if [ -n "$priv_pods" ]; then
            while IFS=$'\t' read -r pod _; do
                [ -z "$pod" ] && continue
                fail "[k8s] Privileged pod: $pod  [CIS 5.2.1]"
                remedy "# Remove securityContext.privileged: true from $pod"
            done <<< "$priv_pods"
        else
            ok "[k8s] No privileged pods (outside kube-system)"
        fi
    fi

    if _k8s_get "pods using hostNetwork" pods --all-namespaces \
        -o jsonpath='{range .items[?(@.spec.hostNetwork==true)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
    then
        hostnet_pods=$(grep -v "^kube-system/" <<< "$_K8S_OUT" || true)
        if [ -n "$hostnet_pods" ]; then
            while IFS= read -r pod; do
                [ -z "$pod" ] && continue
                fail "[k8s] Pod uses hostNetwork: $pod  [CIS 5.2.4]"
                remedy "# Remove hostNetwork: true from $pod spec"
            done <<< "$hostnet_pods"
        else
            ok "[k8s] No pods using hostNetwork (outside kube-system)"
        fi
    fi

    if _k8s_get "pods using hostPID" pods --all-namespaces \
        -o jsonpath='{range .items[?(@.spec.hostPID==true)]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
    then
        hostpid_pods=$(grep -v "^kube-system/" <<< "$_K8S_OUT" || true)
        if [ -n "$hostpid_pods" ]; then
            while IFS= read -r pod; do
                [ -z "$pod" ] && continue
                fail "[k8s] Pod uses hostPID: $pod  [CIS 5.2.2]"
                remedy "# Remove hostPID: true from $pod spec"
            done <<< "$hostpid_pods"
        else
            ok "[k8s] No pods using hostPID (outside kube-system)"
        fi
    fi

    # ── Secrets mounted as env vars ───────────────────────────────────────────
    local env_secrets
    if _k8s_get "secrets in environment variables" pods --all-namespaces \
        -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{range .spec.containers[*]}{range .env[*]}{.valueFrom.secretKeyRef.name}{" "}{end}{end}{"\n"}{end}'
    then
        env_secrets=$(grep -v $'\t *$' <<< "$_K8S_OUT" | grep -v "^kube-system/" || true)
        if [ -n "$env_secrets" ]; then
            while IFS=$'\t' read -r pod secrets; do
                [ -z "$pod" ] && continue
                warn "[k8s] Secrets as env vars in $pod: $secrets  [CIS 5.4.1]"
                remedy "# Mount secrets as volumes instead of env vars in $pod"
            done <<< "$env_secrets"
        else
            ok "[k8s] No secrets exposed as environment variables"
        fi
    fi

    # ── Default service account token automount ───────────────────────────────
    # An unset field means the token is mounted
    local automount_ns ns
    if _k8s_get "default service account token automount" serviceaccounts --all-namespaces \
        --field-selector metadata.name=default \
        -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.automountServiceAccountToken}{"\n"}{end}'
    then
        automount_ns=$(awk -F'\t' '$1 != "" && $1 != "kube-system" && $2 != "false" { print $1 }' <<< "$_K8S_OUT")
        if [ -n "$automount_ns" ]; then
            while IFS= read -r ns; do
                [ -z "$ns" ] && continue
                warn "[k8s] Default SA token automount enabled in namespace: $ns  [CIS 5.1.6]"
                remedy "kubectl patch serviceaccount default -n $(_q "$ns") -p '{\"automountServiceAccountToken\": false}'"
            done <<< "$automount_ns"
        else
            ok "[k8s] Default SA token automount disabled in all namespaces"
        fi
    fi

    # ── Network policies ──────────────────────────────────────────────────────
    local netpol_ns
    if _k8s_get "network policies" networkpolicies --all-namespaces \
        -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}'
    then
        netpol_ns=$_K8S_OUT
        if _k8s_get "namespaces without a network policy" namespaces \
            -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
        then
            found=false
            while IFS= read -r ns; do
                case "$ns" in ""|kube-system|kube-public|kube-node-lease) continue ;; esac
                grep -qxF -- "$ns" <<< "$netpol_ns" && continue
                found=true
                warn "[k8s] No NetworkPolicy in namespace: $ns  [CIS 5.3.2]"
                remedy "# Add a default-deny NetworkPolicy to namespace $ns"
            done <<< "$_K8S_OUT"
            $found || ok "[k8s] All namespaces have NetworkPolicy defined"
        fi
    fi

    # ── Pod Security Standards (PSA) ──────────────────────────────────────────
    local no_pss_ns
    if _k8s_get "Pod Security Standard labels" namespaces \
        -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.labels}{"\n"}{end}'
    then
        no_pss_ns=$(grep -v "kube-system\|kube-public\|kube-node-lease" <<< "$_K8S_OUT" \
            | grep -v "pod-security.kubernetes.io" || true)
        if [ -n "$no_pss_ns" ]; then
            while IFS=$'\t' read -r ns _; do
                [ -z "$ns" ] && continue
                warn "[k8s] No Pod Security Standard label on namespace: $ns  [CIS 5.2]"
                remedy "kubectl label namespace $(_q "$ns") pod-security.kubernetes.io/enforce=baseline"
            done <<< "$no_pss_ns"
        else
            ok "[k8s] All namespaces have Pod Security Standard labels"
        fi
    fi

    # ── etcd encryption ───────────────────────────────────────────────────────
    # Not seen (managed cluster, no rights) also reads as "not confirmed"
    if _k8s_etcd_encrypted; then
        ok "[k8s] etcd encryption provider configured"
    else
        warn "[k8s] etcd encryption at rest not confirmed  [CIS 1.2.31]"
        remedy "# Configure --encryption-provider-config in kube-apiserver"
    fi
}
