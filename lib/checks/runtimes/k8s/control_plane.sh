#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/k8s/control_plane.sh — flags of the control plane pods (kubeadm)
# shellcheck disable=SC2034  # "seen" is read by _k8s_none and _k8s_scanned in k8s.sh

# "P COMPONENT CONTAINER" for each container, "N NAME" for its variables, then
# the command line, one quoted argument per line
_K8S_TPL_CONTROL='{{range .items}}{{$c := index .metadata.labels "component"}}{{range .spec.containers}}P{{"\t"}}{{printf "%q" $c}}{{"\t"}}{{printf "%q" .name}}{{"\n"}}{{range .env}}N{{"\t"}}{{printf "%q" .name}}{{"\n"}}{{end}}{{range .command}}{{printf "%q" .}}{{"\n"}}{{end}}{{range .args}}{{printf "%q" .}}{{"\n"}}{{end}}{{end}}E{{"\n"}}{{end}}'

# COMPONENT|ID|FLAG|TEST|VALUE|TEXT. Tests: is, not (a missing flag passes),
# set, unset, has, lacks (an entry of a comma list; a missing flag fails "has"
# and passes "lacks"), min. The CIS sections are in lib/data/checks.tsv
_K8S_FLAGS='
kube-apiserver|token_auth_file|token-auth-file|unset||no --token-auth-file
kube-apiserver|kubelet_client_cert|kubelet-client-certificate|set||--kubelet-client-certificate is set
kube-apiserver|kubelet_client_key|kubelet-client-key|set||--kubelet-client-key is set
kube-apiserver|kubelet_ca|kubelet-certificate-authority|set||--kubelet-certificate-authority is set
kube-apiserver|authz_always_allow|authorization-mode|authz_lacks|AlwaysAllow|--authorization-mode without AlwaysAllow
kube-apiserver|authz_node|authorization-mode|has|Node|--authorization-mode with Node
kube-apiserver|authz_rbac|authorization-mode|has|RBAC|--authorization-mode with RBAC
kube-apiserver|admission_always_admit|enable-admission-plugins|lacks|AlwaysAdmit|--enable-admission-plugins without AlwaysAdmit
kube-apiserver|admission_node_restriction|enable-admission-plugins|has|NodeRestriction|--enable-admission-plugins with NodeRestriction
kube-apiserver|admission_service_account|disable-admission-plugins|lacks|ServiceAccount|--disable-admission-plugins without ServiceAccount
kube-apiserver|admission_namespace_lifecycle|disable-admission-plugins|lacks|NamespaceLifecycle|--disable-admission-plugins without NamespaceLifecycle
kube-apiserver|profiling|profiling|is|false|--profiling=false
kube-apiserver|audit_log|audit-log-path|set||--audit-log-path is set
kube-apiserver|audit_log_age|audit-log-maxage|min|30|--audit-log-maxage of at least 30 days
kube-apiserver|audit_log_backups|audit-log-maxbackup|min|10|--audit-log-maxbackup of at least 10 files
kube-apiserver|audit_log_size|audit-log-maxsize|min|100|--audit-log-maxsize of at least 100 MB
kube-apiserver|service_account_lookup|service-account-lookup|not|false|--service-account-lookup is not off
kube-apiserver|service_account_key|service-account-key-file|set||--service-account-key-file is set
kube-apiserver|etcd_client_cert|etcd-certfile|set||--etcd-certfile is set
kube-apiserver|etcd_client_key|etcd-keyfile|set||--etcd-keyfile is set
kube-apiserver|etcd_ca|etcd-cafile|set||--etcd-cafile is set
kube-apiserver|tls_cert|tls-cert-file|set||--tls-cert-file is set
kube-apiserver|tls_key|tls-private-key-file|set||--tls-private-key-file is set
kube-apiserver|client_ca|client-ca-file|set||--client-ca-file is set
kube-controller-manager|profiling|profiling|is|false|--profiling=false
kube-controller-manager|service_account_credentials|use-service-account-credentials|is|true|--use-service-account-credentials=true
kube-controller-manager|service_account_key|service-account-private-key-file|set||--service-account-private-key-file is set
kube-controller-manager|root_ca|root-ca-file|set||--root-ca-file is set
kube-controller-manager|bind_address|bind-address|is|127.0.0.1|--bind-address=127.0.0.1
kube-scheduler|profiling|profiling|is|false|--profiling=false
kube-scheduler|bind_address|bind-address|is|127.0.0.1|--bind-address=127.0.0.1
etcd|cert|cert-file|set||--cert-file is set
etcd|key|key-file|set||--key-file is set
etcd|client_cert_auth|client-cert-auth|is|true|--client-cert-auth=true
etcd|auto_tls|auto-tls|not|true|--auto-tls is not on
etcd|peer_cert|peer-cert-file|set||--peer-cert-file is set
etcd|peer_key|peer-key-file|set||--peer-key-file is set
etcd|peer_client_cert_auth|peer-client-cert-auth|is|true|--peer-client-cert-auth=true
etcd|peer_auto_tls|peer-auto-tls|not|true|--peer-auto-tls is not on
'

# _k8s_flag_scan IS_136 — pod commands on stdin; every pod of a component has to pass:
#   none    COMPONENT                      no pod seen
#   hidden  COMPONENT                      a pod does not show its flags
#   ok|bad|manual  COMPONENT  ID  TEXT  SEEN
# The flags are read the way the programs do. Kubernetes: "_" is "-", and a list
# given twice is joined. etcd: one dash is enough. Both: the last value wins
_k8s_flag_scan() {
    ANZEN_K8S_FLAGS=$_K8S_FLAGS ANZEN_K8S_136=${1:-} awk -F'\t' '
        function unq(s) { gsub(/^"|"$/, "", s); return s }
        BEGIN {
            split("profiling use-service-account-credentials service-account-lookup client-cert-auth auto-tls peer-client-cert-auth peer-auto-tls", f, " ")
            for (i in f) bool[f[i]] = 1
            split("authorization-mode enable-admission-plugins disable-admission-plugins", f, " ")
            for (i in f) list[f[i]] = 1
        }
        function store(name, v) {
            if (name in bool) v = v ~ /^(1|t|T|TRUE|true|True)$/ ? "true" : "false"
            if (name in list) gsub(/\\"/, "", v)
            val[pod, name] = ((name in list) && ((pod, name) in val)) ? val[pod, name] "," v : v
            flags[pod]++
        }
        # The container of the component: by its name or its program. The other
        # containers of the pod do not count. Without one the flags are hidden
        function close_pod(    p, found) {
            for (p = first; p <= pod; p++) if (match_name[p] || program[p] == comp[p]) found = 1
            for (p = first; p <= pod; p++) {
                if (found && !(match_name[p] || program[p] == comp[p])) { comp[p] = ""; continue }
                if (!found || !flags[p] || (program[p] != "" && program[p] != comp[p]) || \
                    (p, "config-file") in val) hidden[comp[p]] = 1
            }
            first = pod + 1
        }
        BEGIN { first = 1 }
        $1 == "P" { pod++; comp[pod] = unq($2); match_name[pod] = unq($3) == comp[pod]; flag = ""; start = 1; next }
        $1 == "E" { close_pod(); next }
        pod == 0 || $0 == "" { next }
        $1 == "N" {
            name = unq($2)
            if (comp[pod] == "etcd" && sub(/^ETCD_/, "", name)) {
                name = tolower(name); gsub(/_/, "-", name); env[pod, name] = 1
                if (name == "config-file") hidden["etcd"] = 1
            }
            next
        }
        {
            arg = unq($0)
            # Kubernetes puts the value of a variable in the place of $(NAME)
            if (index(arg, "$(")) hidden[comp[pod]] = 1
            if (start && arg !~ /^-/) { program[pod] = arg; sub(/^.*\//, "", program[pod]); start = 0; next }
            start = 0
            if (comp[pod] == "etcd") sub(/^-+/, "--", arg)
            if (arg ~ /^--./) {
                sub(/^--/, "", arg); eq = index(arg, "=")
                flag = eq ? substr(arg, 1, eq - 1) : arg
                if (comp[pod] != "etcd") gsub(/_/, "-", flag)
                if (eq) { store(flag, substr(arg, eq + 1)); flag = "" }
                # "--profiling false" means true: only "=" gives a switch a value
                else if (flag in bool) { store(flag, "true"); flag = "" }
                else { val[pod, flag] = ((pod, flag) in val) ? val[pod, flag] : ""; flags[pod]++ }
            } else if (flag != "") {
                if (val[pod, flag] == "") delete val[pod, flag]
                store(flag, arg); flag = ""
            }
        }
        function passes(p, name, test, want,    v, there, listed) {
            there = (p, name) in val; v = there ? val[p, name] : ""
            listed = index("," v ",", "," want ",") > 0
            if (test == "is") return v == want
            if (test == "not") return v != want
            if (test == "set") return v != ""
            if (test == "unset") return !there
            if (test == "has") return listed
            if (test == "lacks") return !listed
            # Without the flag the API server allows everything
            if (test == "authz_lacks") return v != "" && !listed
            # Kubernetes 1.36 gave the limits of the audit log a default that is enough
            if (test == "min" && !there) return ENVIRON["ANZEN_K8S_136"] == "yes"
            if (test == "min") return v ~ /^[0-9]+$/ && v + 0 >= want + 0
            return 0
        }
        END {
            n = split(ENVIRON["ANZEN_K8S_FLAGS"], line, "\n")
            for (i = 1; i <= n; i++) {
                if (split(line[i], f, "|") < 6) continue
                here = 0; bad = 0; unsure = 0; seen = ""
                for (p = 1; p <= pod; p++) {
                    if (comp[p] != f[1]) continue
                    here++
                    v = ((p, f[3]) in val) ? "--" f[3] "=" val[p, f[3]] : "--" f[3] " is not set"
                    if (index("; " seen "; ", "; " v "; ") == 0) seen = seen (seen == "" ? "" : "; ") v
                    # The modes can be in a file on the node, the scheduler
                    # ignores --profiling with a file, etcd reads its environment
                    if ((f[3] == "authorization-mode" && ((p, "authorization-config") in val)) || \
                        (f[1] == "kube-scheduler" && f[3] == "profiling" && ((p, "config") in val)) || \
                        (!((p, f[3]) in val) && ((p, f[3]) in env))) unsure = 1
                    else if (!passes(p, f[3], f[4], f[5])) bad = 1
                }
                if (!here) { if (!(f[1] in told)) print "none\t" f[1]; told[f[1]] = 1; continue }
                # One pod that hides its flags is enough: no result is sure
                if (f[1] in hidden) { if (!(f[1] in told)) print "hidden\t" f[1]; told[f[1]] = 1; continue }
                print (bad ? "bad" : unsure ? "manual" : "ok") "\t" f[1] "\t" f[2] "\t" f[6] "\t" substr(seen, 1, 500)
            }
            print "end"
        }' | tr '\\' '%'
}

# _k8s_is_136 — "yes" for an API server of 1.36 or later, "no" for an older one,
# empty when the version cannot be read.
# shortcut: one API server answers for all, read each pod's image if a cluster
# that is half upgraded to 1.36 has to be judged right
_k8s_is_136() {
    kubectl get --raw /version 2>/dev/null \
        | sed -nE 's/.*"gitVersion": *"v([0-9]+)\.([0-9]+)\..*/\1 \2/p' \
        | awk 'NR == 1 { print ($1 > 1 || ($1 == 1 && $2 >= 36)) ? "yes" : "no" }'
}

# _k8s_flag_advice COMPONENT ID IS_136 — what stops working when this flag is set
# without preparation
_k8s_flag_advice() {
    case "$1 $2" in
        *\ kubelet_ca) echo " Give the kubelets signed certificates first (serverTLSBootstrap), or kubectl logs and exec stop working." ;;
        etcd\ *|*\ etcd_*) echo " First take a snapshot (etcdctl snapshot save FILE) and give etcd and the API server certificates of the same authority, or the cluster stops answering." ;;
        *\ authz_*) echo " Create the roles and bindings that people and programs need first, or they are refused." ;;
        *\ audit_log) echo " It also needs --audit-policy-file, and both paths mounted into the pod." ;;
        *\ audit_log_*) [ -n "$3" ] || echo " From Kubernetes 1.36 the default is enough." ;;
        *\ bind_address) echo " Monitoring from other machines loses access." ;;
    esac
}

_k8s_control_plane_checks() {
    _k8s_get "control plane flags" k8s.control_plane.visible pods -n kube-system \
        -l 'component in (kube-apiserver,kube-controller-manager,kube-scheduler,etcd)' \
        -o go-template="$_K8S_TPL_CONTROL" || return 0

    local -A seen=()
    local result component id text value missing="" is_136
    is_136=$(_k8s_is_136)
    while IFS=$'\t' read -r result component id text value; do
        [ "$result" = end ] && { seen[end]=1; continue; }
        if [ "$result" = none ]; then missing+="${missing:+, }$component"; continue; fi
        if [ "$result" = hidden ]; then
            _k8s_f k8s.control_plane.visible k8s.component "$component"; f_status manual
            info "[k8s] Flags not checked, the pod does not show them (script, variables or a configuration file): $component"
            continue
        fi
        _k8s_f "k8s.${component//-/_}.$id" k8s.component "$component"
        f_evidence api "kubectl get pods -n kube-system" "$value"
        case "$result" in
            ok)  ok "[k8s] $component: $text" ;;
            bad) warn "[k8s] $component does not have the expected setting: $text"
                 remedy "# One control plane node at a time: copy /etc/kubernetes/manifests/$component.yaml to another folder (the kubelet runs every file in that one), change the flag, and wait until the pod runs and kubectl get nodes answers. A wrong value stops the component: put the copy back. Set it in the kubeadm-config ConfigMap too, or an upgrade can drop it.$(_k8s_flag_advice "$component" "$id" "$is_136") Seen: $value" ;;
            *)   f_status manual
                 case "$id" in
                     authz_*) info "[k8s] $component reads its authorization modes from a file, check there: $text" ;;
                     *) info "[k8s] $component takes this setting from a file or its environment, check there: $text" ;;
                 esac ;;
        esac
    done < <(_k8s_flag_scan "$is_136" <<< "$_K8S_OUT")
    _k8s_scanned k8s.control_plane.visible "control plane flags"

    # Managed clusters, k3s, or an etcd outside the cluster
    if [ -n "$missing" ]; then
        _k8s_f k8s.control_plane.visible k8s.cluster "$_K8S_CLUSTER"; f_status not_applicable
        info "[k8s] Flags not checked, no such pods in kube-system: $missing (managed cluster, k3s or run outside the cluster)"
    fi
}
