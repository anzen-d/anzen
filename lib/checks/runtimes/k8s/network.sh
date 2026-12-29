#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/k8s/network.sh — what is reachable from outside, and default deny
# shellcheck disable=SC2034  # "seen" is read by _k8s_none and _k8s_scanned in k8s.sh

_K8S_TPL_SERVICES='{{range .items}}{{.spec.type}}{{"\t"}}{{.metadata.namespace}}/{{.metadata.name}}{{"\t"}}{{range .spec.ports}}{{.port}}{{with .nodePort}}:{{.}}{{end}} {{end}}{{"\t"}}{{range .spec.loadBalancerSourceRanges}}{{.}} {{end}}{{"\n"}}{{end}}'
_K8S_TPL_INGRESSES='{{range .items}}{{.metadata.namespace}}/{{.metadata.name}}{{"\t"}}{{if .spec.tls}}tls{{end}}{{"\n"}}{{end}}'

# One line per policy that selects every pod of its namespace:
#   NAMESPACE  TYPES  INGRESS_RULES  EGRESS_RULES
# with an "x" for each rule that names no peer and no port: it allows everything
_K8S_TPL_POLICIES='{{range .items}}{{if not (or .spec.podSelector.matchLabels .spec.podSelector.matchExpressions)}}{{.metadata.namespace}}{{"\t"}}{{range .spec.policyTypes}}{{.}} {{end}}{{"\t"}}{{range .spec.ingress}}{{if not (or .from .ports)}}x{{end}}{{end}}{{"\t"}}{{range .spec.egress}}{{if not (or .to .ports)}}x{{end}}{{end}}{{"\n"}}{{end}}{{end}}'

_k8s_network_checks() {
    local -A seen=([end]=1)
    local type name ports ranges tls

    # A NodePort opens the port on every node. kube-system is not left out
    if _k8s_get "services reachable from outside" k8s.network.exposed_service services --all-namespaces \
        -o go-template="$_K8S_TPL_SERVICES"
    then
        while IFS=$'\t' read -r type name ports ranges; do
            case "$type" in NodePort|LoadBalancer) ;; *) continue ;; esac
            seen[exposed_service]=1 ports=${ports% } ranges=${ranges% }
            _k8s_f k8s.network.exposed_service k8s.service "$name"
            f_evidence api "kubectl get services" "$type, port:nodePort $ports${ranges:+, allowed sources $ranges}"
            if [ "$type" = LoadBalancer ] && [ -n "$ranges" ] && [[ " $ranges " != *" 0.0.0.0/0 "* && " $ranges " != *" ::/0 "* ]]; then
                f_status manual
                info "[k8s] Service $name is a LoadBalancer for listed sources only: $ranges"
            else
                warn "[k8s] Service reachable from outside the cluster: $name ($type)"
                remedy "# If it must not be public: use type ClusterIP, or set loadBalancerSourceRanges or a firewall rule"
            fi
        done <<< "$_K8S_OUT"
        _k8s_none network exposed_service "No NodePort or LoadBalancer services"
    fi

    if _k8s_get "ingresses without TLS" k8s.network.ingress_tls ingresses.networking.k8s.io --all-namespaces \
        -o go-template="$_K8S_TPL_INGRESSES"
    then
        while IFS=$'\t' read -r name tls; do
            [ -n "$name" ] && [ -z "$tls" ] || continue
            seen[ingress_tls]=1
            _k8s_f k8s.network.ingress_tls k8s.ingress "$name"
            f_evidence api "kubectl get ingresses" "spec.tls is not set"
            warn "[k8s] Ingress without TLS: $name"
            remedy "# Add spec.tls with a certificate secret, unless TLS ends in front of the cluster"
        done <<< "$_K8S_OUT"
        _k8s_none network ingress_tls "All ingresses have TLS"
    fi

    # Default deny: a policy for all pods, and none that allows everybody
    local policies ns dir
    _k8s_get "default-deny network policies" k8s.network.default_deny networkpolicies.networking.k8s.io \
        --all-namespaces -o go-template="{{range .items}}N{{\"\\t\"}}{{.metadata.namespace}}{{\"\\n\"}}{{end}}$_K8S_TPL_POLICIES" || return 0
    policies=$_K8S_OUT
    unset 'seen[end]'
    while IFS=$'\t' read -r dir ns; do
        [ "$dir" = end ] && { seen[end]=1; continue; }
        seen["default_deny_${dir,,}"]=1
        _k8s_f "k8s.network.default_deny_${dir,,}" k8s.namespace "$ns"
        f_evidence api "kubectl get networkpolicies" "no policy selects all pods for $dir, or one allows everything"
        if [ "$dir" = Ingress ]; then warn "[k8s] No default deny for Ingress in namespace: $ns"
        else warn "[k8s] No default deny for Egress in namespace: $ns"; fi
        remedy "# Add a NetworkPolicy with an empty podSelector, policyTypes [$dir] and no rules"
    done < <(awk -F'\t' '
        $1 == "N" { all[$2] = 1; next }
        $1 != "" {
            if (index($2, "Ingress")) { if ($3 != "") open[$1, "Ingress"] = 1; else deny[$1, "Ingress"] = 1 }
            if (index($2, "Egress"))  { if ($4 != "") open[$1, "Egress"] = 1;  else deny[$1, "Egress"] = 1 }
        }
        END { for (ns in all) for (i = 1; i <= 2; i++) {
            d = i == 1 ? "Ingress" : "Egress"
            if (!((ns, d) in deny) || ((ns, d) in open)) print d "\t" ns
        } print "end" }' <<< "$policies" | sort)
    _k8s_scanned k8s.network.default_deny "default-deny network policies"
    # Namespaces without any policy have their own finding
    [ -n "$policies" ] || return 0
    _k8s_none network default_deny_ingress "Namespaces with a NetworkPolicy deny incoming traffic by default"
    _k8s_none network default_deny_egress "Namespaces with a NetworkPolicy deny outgoing traffic by default"
}
