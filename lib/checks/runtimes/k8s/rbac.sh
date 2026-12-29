#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# runtimes/k8s/rbac.sh — roles that give too much, and who is bound to them
# shellcheck disable=SC2034  # "seen" is read by _k8s_none and _k8s_scanned in k8s.sh

# Names of roles, bindings and subjects may hold a newline or a tab, so they
# leave the templates as quoted strings (printf %q) and never as raw text
_K8S_TPL_ROLES='{{range .items}}R{{"\t"}}{{.kind}}{{"\t"}}{{with .metadata.namespace}}{{printf "%q" .}}{{end}}{{"\t"}}{{printf "%q" .metadata.name}}{{"\n"}}{{range .rules}}r{{"\t"}}{{range .apiGroups}}{{printf "%q" .}} {{end}}{{"\t"}}{{range .resources}}{{printf "%q" .}} {{end}}{{"\t"}}{{range .verbs}}{{printf "%q" .}} {{end}}{{"\t"}}{{range .resourceNames}}{{if .}}named{{else}}any{{end}}{{end}}{{"\n"}}{{end}}{{end}}'
_K8S_TPL_BINDINGS='{{range .items}}B{{"\t"}}{{.kind}}{{"\t"}}{{with .metadata.namespace}}{{printf "%q" .}}{{end}}{{"\t"}}{{printf "%q" .metadata.name}}{{"\t"}}{{.roleRef.kind}}{{"\t"}}{{printf "%q" .roleRef.name}}{{"\n"}}{{range .subjects}}s{{"\t"}}{{.kind}}{{"\t"}}{{with .namespace}}{{printf "%q" .}}{{end}}{{"\t"}}{{printf "%q" .name}}{{"\n"}}{{end}}{{end}}'

# Roles that Kubernetes creates itself and that need one of the rights below:
#   ROLE|RIGHTS|EXPECTED SUBJECT ("-": meant for users, any subject)
# The label kubernetes.io/bootstrapping=rbac-defaults and the prefix "system:"
# prove nothing: whoever can create a role can set both. A role is skipped only
# when its name is listed here and it has no right beyond the listed ones
# (Kubernetes puts back missing rights at start, it does not remove added ones).
# The list is the same in the bootstrap policy of Kubernetes 1.28 to 1.38, except
# for two controllers that stopped reading secrets in 1.32 and one added in 1.37.
_K8S_BUILTIN_ROLES='
ClusterRole/admin|change escalate exec pods secrets|-
ClusterRole/cluster-admin|change full wildcard secrets escalate pods exec|-
ClusterRole/edit|change escalate exec pods secrets|-
ClusterRole/system:aggregate-to-edit|change escalate exec pods secrets|-
ClusterRole/system:controller:clusterrole-aggregation-controller|escalate|ServiceAccount kube-system/clusterrole-aggregation-controller
ClusterRole/system:controller:cronjob-controller|pods|ServiceAccount kube-system/cronjob-controller
ClusterRole/system:controller:daemon-set-controller|change pods|ServiceAccount kube-system/daemon-set-controller
ClusterRole/system:controller:deployment-controller|change pods|ServiceAccount kube-system/deployment-controller
ClusterRole/system:controller:expand-controller|secrets|ServiceAccount kube-system/expand-controller
ClusterRole/system:controller:generic-garbage-collector|change exec pods secrets wildcard|ServiceAccount kube-system/generic-garbage-collector
ClusterRole/system:controller:horizontal-pod-autoscaler|wildcard|ServiceAccount kube-system/horizontal-pod-autoscaler
ClusterRole/system:controller:job-controller|change pods|ServiceAccount kube-system/job-controller
ClusterRole/system:controller:namespace-controller|exec secrets wildcard|ServiceAccount kube-system/namespace-controller
ClusterRole/system:controller:persistent-volume-binder|pods secrets|ServiceAccount kube-system/persistent-volume-binder
ClusterRole/system:controller:replicaset-controller|change pods|ServiceAccount kube-system/replicaset-controller
ClusterRole/system:controller:replication-controller|change pods|ServiceAccount kube-system/replication-controller
ClusterRole/system:controller:resourcequota-controller|secrets wildcard|ServiceAccount kube-system/resourcequota-controller
ClusterRole/system:controller:statefulset-controller|change pods|ServiceAccount kube-system/statefulset-controller
ClusterRole/system:controller:storage-version-migrator-controller|change pods secrets wildcard|ServiceAccount kube-system/storage-version-migrator-controller
ClusterRole/system:kube-controller-manager|secrets wildcard|User system:kube-controller-manager
ClusterRole/system:kubelet-api-admin|wildcard|-
ClusterRole/system:node|pods secrets|Group system:nodes
Role/kube-system/system:controller:bootstrap-signer|secrets|ServiceAccount kube-system/bootstrap-signer
Role/kube-system/system:controller:token-cleaner|secrets|ServiceAccount kube-system/token-cleaner
'

# _k8s_rbac_scan — role and binding records on stdin, one result per line:
#   KIND  ROLE  NAME (role or binding)  RIGHT or SUBJECT  SUBJECTS OF THE ROLE
# Escapes of the quoted names end as "%", which no role or binding name can
# hold: the terminal output would turn a backslash sequence into the real byte
_k8s_rbac_scan() {
    ANZEN_K8S_BUILTIN=$_K8S_BUILTIN_ROLES awk -F'\t' '
        function unq(s) { gsub(/^"|"$/, "", s); return s }
        # has(LIST, WORD...) — is one of the words, or "*", in a quoted list?
        function has(list, words,    n, a, i) {
            if (index(list, "\"*\" ")) return 1
            n = split(words, a, " ")
            for (i = 1; i <= n; i++) if (index(list, "\"" a[i] "\" ")) return 1
            return 0
        }
        function add(right) {
            if (index(" " rights[role] " ", " " right " ") == 0)
                rights[role] = rights[role] (rights[role] == "" ? "" : " ") right
        }
        function add_to(list, item) {
            if (item == "" || index(", " list ", ", ", " item ", ")) return list
            return list == "" ? item : list ", " item
        }
        BEGIN {
            n = split(ENVIRON["ANZEN_K8S_BUILTIN"], line, "\n")
            for (i = 1; i <= n; i++) {
                if (split(line[i], f, "|") < 3) continue
                builtin[f[1]] = " " f[2] " "; expect[f[1]] = f[3]
            }
            # What Kubernetes, kubeadm and k3s bind at installation
            split("ClusterRoleBinding/system:public-info-viewer>ClusterRole/system:public-info-viewer>Group system:authenticated;" \
                  "ClusterRoleBinding/system:public-info-viewer>ClusterRole/system:public-info-viewer>Group system:unauthenticated;" \
                  "ClusterRoleBinding/system:basic-user>ClusterRole/system:basic-user>Group system:authenticated;" \
                  "ClusterRoleBinding/system:discovery>ClusterRole/system:discovery>Group system:authenticated;" \
                  "ClusterRoleBinding/system:service-account-issuer-discovery>ClusterRole/system:service-account-issuer-discovery>Group system:serviceaccounts;" \
                  "ClusterRoleBinding/kube-apiserver-kubelet-admin>ClusterRole/system:kubelet-api-admin>User kube-apiserver;" \
                  "RoleBinding/kube-public/kubeadm:bootstrap-signer-clusterinfo>Role/kube-public/kubeadm:bootstrap-signer-clusterinfo>User system:anonymous", f, ";")
            for (i in f) stock[f[i]] = 1
        }
        $1 == "R" {
            role = $2 "/" ($3 == "" ? "" : unq($3) "/") unq($4)
            order[++roles] = role; next
        }
        $1 == "r" {
            core = has($2, "") || index($2, "\"\" ")
            rbac = has($2, "rbac.authorization.k8s.io")
            if (index($2, "\"*\" ") && index($3, "\"*\" ") && index($4, "\"*\" ")) add("full")
            if (index($3, "\"*\" ") || index($4, "\"*\" ")) add("wildcard")
            # With resourceNames the role reads known secrets only: a list then
            # needs a field selector with one of the names. The empty name is
            # the name of a request without one, so it allows listing them all
            if (core && has($3, "secrets") && has($4, "get list watch") && ($5 == "" || index($5, "any"))) add("secrets")
            if (rbac && has($3, "roles clusterroles") && has($4, "escalate bind")) add("escalate")
            if ((core || has($2, "authentication.k8s.io")) && has($4, "impersonate") && \
                (has($3, "users groups serviceaccounts uids") || index($3, "\"userextras/"))) add("escalate")
            if (core && has($3, "pods") && has($4, "create")) add("pods")
            if (has($2, "apps batch extensions") && \
                has($3, "deployments daemonsets statefulsets replicasets jobs cronjobs") && \
                has($4, "create update patch")) add("pods")
            if (core && has($3, "replicationcontrollers") && has($4, "create update patch")) add("pods")
            # RBAC also knows "*/exec"; "pods/*" has no meaning there
            if (core && has($3, "pods/exec pods/attach */exec */attach") && has($4, "get create")) add("exec")
            # A new debug container, or another image in a running pod
            if (core && has($3, "pods pods/ephemeralcontainers */ephemeralcontainers") && has($4, "update patch")) add("change")
            next
        }
        $1 == "B" {
            binding = $2 "/" ($3 == "" ? "" : unq($3) "/") unq($4)
            ref = $5 "/" ($5 == "Role" ? unq($3) "/" : "") unq($6)
            next
        }
        $1 == "s" {
            # Users and groups have no namespace; the API accepts one and ignores it
            who = $2 " " ($2 == "ServiceAccount" ? unq($3) "/" : "") unq($4)
            # The user name of a service account means the same account
            if ($2 == "User" && split(unq($4), f, ":") == 4 && f[1] ":" f[2] == "system:serviceaccount")
                who = "ServiceAccount " f[3] "/" f[4]
            bound[ref] = add_to(bound[ref], who)
            if ((binding ">" ref ">" who) in stock) next
            if (who == "User system:anonymous" || who == "Group system:unauthenticated") kind = "anonymous"
            else if (who == "Group system:authenticated") kind = "authenticated"
            else if (who ~ /^Group system:serviceaccounts(:|$)/) kind = "all_sa"
            else if (who ~ /^ServiceAccount [^\/]*\/default$/) kind = "default_sa"
            else kind = ""
            if (kind != "") print kind "\t" ref "\t" binding "\t" who "\t"
            # A binding with another name than these three is already reported
            if (ref == "ClusterRole/cluster-admin" && who !~ /^Group (system:masters|kubeadm:cluster-admins)$/ && \
                binding ~ /^ClusterRoleBinding\/(cluster-admin|system:masters|kubeadm:cluster-admins)$/)
                print "admin_subject\t" ref "\t" binding "\t" who "\t"
            # Rights over all namespaces, or over the one with the cluster parts
            if ((binding ~ /^ClusterRoleBinding\// && ref ~ /^ClusterRole\/(admin|edit|system:kubelet-api-admin)$/) || \
                (binding ~ /^RoleBinding\// && ref == "ClusterRole/cluster-admin") || \
                (binding ~ /^RoleBinding\/kube-system\// && ref ~ /^ClusterRole\/(admin|edit)$/))
                print "broad\t" ref "\t" binding "\t" who "\t"
            if ((ref in expect) && expect[ref] != "-" && who != expect[ref])
                print "borrowed\t" ref "\t" binding "\t" who "\t"
            next
        }
        END {
            for (i = 1; i <= roles; i++) {
                role = order[i]
                n = split(rights[role], f, " ")
                who = bound[role] == "" ? "nobody" : bound[role]
                full = index(" " rights[role] " ", " full ")
                for (j = 1; j <= n; j++) {
                    if (role in builtin) {
                        if (index(builtin[role], " " f[j] " ")) continue
                        print "changed\t" role "\t" role "\t" f[j] "\t" who
                    } else if (!full || f[j] == "full")
                        print f[j] "\t" role "\t" role "\t" f[j] "\t" who
                }
            }
            print "end"
        }' | tr '\\' '%' | sort -u
}

_k8s_rbac_checks() {
    local records="" complete=true resource tpl kind role name what who short type
    for resource in clusterroles roles clusterrolebindings rolebindings; do
        tpl=$_K8S_TPL_ROLES
        [[ "$resource" == *bindings ]] && tpl=$_K8S_TPL_BINDINGS
        if _k8s_get "rights in $resource" k8s.rbac.read "$resource.rbac.authorization.k8s.io" \
            --all-namespaces -o go-template="$tpl"
        then records+="$_K8S_OUT"$'\n'
        else complete=false
        fi
    done

    local -A seen=()
    while IFS=$'\t' read -r kind role name what who; do
        seen[$kind]=1
        [ "$kind" = end ] && continue
        case "$kind $role" in
            admin_subject*|"broad ClusterRole/cluster-admin") seen[cluster_admin_binding]=1 ;;
        esac
        type=${name%%/*} short=${name#*/}
        case "$kind" in
            full|wildcard|secrets|escalate|pods|exec|change|changed)
                _k8s_f "k8s.rbac.$kind" "k8s.${type,,}" "$short"
                if $complete; then f_evidence api "kubectl get ${type,,}" "$what; bound to: ${who:0:500}"
                else f_evidence api "kubectl get ${type,,}" "$what"; fi ;;
            *)
                _k8s_f "k8s.rbac.$kind" "k8s.${type,,}" "$short"
                f_evidence api "kubectl get ${type,,}" "$what: $role" ;;
        esac
        case "$kind" in
            full)      fail "[k8s] $role allows everything (wildcard groups, resources and verbs)" ;;
            wildcard)  warn "[k8s] $role uses a wildcard for resources or verbs" ;;
            secrets)   warn "[k8s] $role can read all secrets in its scope" ;;
            escalate)  warn "[k8s] $role can raise rights (escalate, bind or impersonate)" ;;
            pods)      warn "[k8s] $role can start pods" ;;
            exec)      warn "[k8s] $role can run commands in pods (exec or attach)" ;;
            change)    warn "[k8s] $role can change running pods (debug container or another image)" ;;
            changed)   warn "[k8s] Built-in $role has a right that is not in the Kubernetes defaults: $what" ;;
            borrowed)  warn "[k8s] Built-in $role is given to $what by $name" ;;
            admin_subject) fail "[k8s] $name gives cluster-admin to $what" ;;
            broad)     warn "[k8s] $name gives broad rights ($role) to $what" ;;
            anonymous) fail "[k8s] $name gives $role to requests without a login ($what)" ;;
            authenticated) warn "[k8s] $name gives $role to every login ($what)" ;;
            all_sa)    warn "[k8s] $name gives $role to every service account ($what)" ;;
            default_sa) warn "[k8s] $name gives $role to a default service account ($what)" ;;
        esac
        # Advice only: which right is needed is a question for the owner
        case "$kind" in
            full|wildcard|secrets|escalate|pods|exec|change|changed)
                remedy "# Name only the resources and verbs that are needed. Review: kubectl describe ${type,,} $(_k8s_ref "$short")" ;;
            default_sa)
                remedy "# Give the workload its own service account. Review: kubectl describe ${type,,} $(_k8s_ref "$short")" ;;
            *)
                remedy "# Remove the subject if it is not needed. Review: kubectl describe ${type,,} $(_k8s_ref "$short")" ;;
        esac
    done < <(_k8s_rbac_scan <<< "$records")
    _k8s_scanned k8s.rbac.read "roles and bindings"

    $complete || return 0
    _k8s_none rbac full "No other role allows everything"
    _k8s_none rbac wildcard "No role with wildcards besides the built-in ones"
    _k8s_none rbac secrets "No role reads all secrets besides the built-in ones"
    _k8s_none rbac escalate "No role can raise rights besides the built-in ones"
    _k8s_none rbac pods "No role can start pods besides the built-in ones"
    _k8s_none rbac exec "No role can run commands in pods besides the built-in ones"
    _k8s_none rbac change "No role can change running pods besides the built-in ones"
    _k8s_none rbac changed "Built-in roles have no added rights"
    _k8s_none rbac borrowed "Built-in system roles are bound to their own components only"
    _k8s_none rbac admin_subject "The built-in cluster-admin bindings have no added subjects"
    _k8s_none rbac broad "No broad built-in role is bound to the whole cluster or in kube-system"
    # k8s.sh reads the ClusterRoleBindings, this file all the others
    $_K8S_ADMIN_OK && _k8s_none rbac cluster_admin_binding "No unexpected cluster-admin bindings"
    _k8s_none rbac anonymous "No rights for requests without a login besides the defaults"
    _k8s_none rbac authenticated "No rights for every login besides the defaults"
    _k8s_none rbac all_sa "No rights for all service accounts besides the defaults"
    _k8s_none rbac default_sa "Default service accounts have no rights"
}
