#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_k8s.bats — Kubernetes checks against a stubbed kubectl.
# The stub fails like the real one: denied resources, a missing resource type
# and "get NAME --all-namespaces" all exit 1 with nothing on stdout.
# The files in fixtures/k8s are what the templates printed on a real API server
# (Kubernetes 1.31): the RBAC defaults, and in bad_* objects made for the tests.

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/runtimes/k8s.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/docker_security.sh"

    CURRENT_SECTION="Container Security"

    # A cluster with nothing to report; tests change one value
    DENY="" ANON=401 BINDINGS="" PRIV="" HOSTNET="" HOSTPID="" ENVS=$'demo/app\t  '
    SA=$'demo\tfalse\nkube-system\t' NETPOL=demo NAMESPACES=$'demo\nkube-system'
    LABELS=$'demo\t{"pod-security.kubernetes.io/enforce":"baseline"}\nkube-system\t{}'
    BAD=false PODS="" CONTROL=""
    OPENSHIFT="" APISERVER='kube-apiserver-a ["kube-apiserver","--encryption-provider-config=/etc/enc.yaml"] '
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp" "$FINDINGS_FILE.meta"; }

curl() { printf '%s' "$ANON"; }

# _template ARGS — answer to a go-template query: the RBAC defaults, and with
# BAD=true also the objects with problems. PODS and CONTROL replace the pods
_template() {
    local kind=${2%%.*} dir="$ANZEN_DIR/tests/fixtures/k8s"
    [ "$DENY" = "$kind" ] && return 1
    [[ "$*" == *"component in"* ]] && kind=control_plane
    case "$kind" in
        clusterroles|roles|clusterrolebindings|rolebindings) cat "$dir/$kind" ;;
        pods) [ -z "$PODS" ] || { printf '%s\n' "$PODS"; return; } ;;
        control_plane) [ -z "$CONTROL" ] || { printf '%s\n' "$CONTROL"; return; } ;;
    esac
    if $BAD; then cat "$dir/bad_$kind"; fi
}

kubectl() {
    case "$*" in
        "config current-context") echo prod; return ;;
        "config view"*) printf 'https://k8s.example.com:6443'; return ;;
        "get --raw /version")
            [ "$DENY" != unreachable ] || return 1
            [ -z "$VER" ] || printf '{\n  "major": "1",\n  "gitVersion": "%s",\n  "platform": "linux/amd64"\n}\n' "$VER"
            return 0 ;;
        cluster-info) [ -z "$DENY" ]; return ;;
    esac
    [ "$1" = get ] || return 1
    if [ "$DENY" = all ] || [ "$DENY" = "$2" ]; then
        echo "Error from server (Forbidden)" >&2; return 1
    fi
    case "$*" in
        *"eq .roleRef.name"*) printf '%s' "$BINDINGS"; return ;;
        *'{{range .items}}{{.metadata.namespace}}'*secretKeyRef*) printf '%s' "$ENVS"; return ;;
        *go-template*) _template "$@"; return ;;
    esac
    case "$*" in
        "get serviceaccount"*" default "*--all-namespaces*) return 1 ;;
        "get apiserver"*) [ -n "$OPENSHIFT" ] && printf '%s' "$OPENSHIFT" ;;
        *component=kube-apiserver*) printf '%s' "$APISERVER" ;;
        *securityContext.privileged*) printf '%s' "$PRIV" ;;
        *hostNetwork*) printf '%s' "$HOSTNET" ;;
        *hostPID*) printf '%s' "$HOSTPID" ;;
        *serviceaccounts*) printf '%s' "$SA" ;;
        *networkpolicies*) printf '%s' "$NETPOL" ;;
        *metadata.labels*) printf '%s' "$LABELS" ;;
        *namespaces*) printf '%s' "$NAMESPACES" ;;
        *) return 1 ;;
    esac
}

_run() { : > "$FINDINGS_FILE"; _k8s_checks >/dev/null; }
# _first_checks_only — leave out the checks in k8s/*.sh: a full run is slow
_first_checks_only() {
    local p
    for p in rbac pod network control_plane; do eval "_k8s_${p}_checks() { :; }"; done
}
# _part PART — run only one of them
_part() { : > "$FINDINGS_FILE"; "_k8s_$1_checks" >/dev/null; }
_has() { grep -qF -- "$1" "$FINDINGS_FILE"; }

@test "k8s: a clean cluster gives OK and one line about the control plane" {
    _run
    [ "$(grep -c '^OK' "$FINDINGS_FILE")" -eq 38 ]
    [ "$(grep -v '^OK' "$FINDINGS_FILE" | cut -f1,3)" = $'INFO\t[k8s] Flags not checked, no such pods in kube-system: kube-apiserver, kube-controller-manager, kube-scheduler, etcd (managed cluster, k3s or run outside the cluster)' ]
}

@test "k8s: no rights on the cluster never reads as OK" {
    DENY=all
    _run
    # Only the anonymous request does not depend on the rights of the login
    [ "$(grep '^OK' "$FINDINGS_FILE" | cut -f3)" = "[k8s] API server requires authentication" ]
    [ "$(grep -c '^WARN.*Could not check' "$FINDINGS_FILE")" -eq 17 ]
    _has "etcd encryption at rest not confirmed"
}

@test "k8s: one denied resource only affects its own checks" {
    DENY=pods
    _run
    [ "$(grep -c 'Could not check.*kubectl get pods failed' "$FINDINGS_FILE")" -eq 6 ]
    _has "[k8s] No unexpected cluster-admin bindings"
    DENY=networkpolicies
    _run
    _has "Could not check network policies"
    run grep "No NetworkPolicy in\|All namespaces have NetworkPolicy" "$FINDINGS_FILE"
    [ "$status" -eq 1 ]
}

@test "k8s: the module runs the checks for a login that cannot run cluster-info" {
    DENY=all
    run_docker_security_check >/dev/null || true
    _has "Runtime detected: Kubernetes"
    _has "Could not check privileged pods"
}

@test "k8s: an unreachable cluster is not audited" {
    DENY=unreachable
    run_docker_security_check >/dev/null || true
    run grep -F "[k8s]" "$FINDINGS_FILE"
    [ "$status" -eq 1 ]
    _has "Kubernetes is configured for kubectl, but the cluster gave no answer"
}

@test "k8s: a pod or namespace with true in its name is not privileged" {
    PRIV=$'truenas/true-app\tfalse '; _run
    ! grep -F "Privileged pod" "$FINDINGS_FILE" || false
    _has "No privileged pods (outside kube-system)"
}

@test "k8s: anonymous access is judged by a request without credentials" {
    _first_checks_only
    ANON=200; _run
    grep -q $'^WARN\t.*responds to unauthenticated requests' "$FINDINGS_FILE"
    ANON=401; _run
    grep -q $'^OK\t.*API server requires authentication' "$FINDINGS_FILE"
    ANON=403; _run
    grep -q $'^INFO\t.*accepts anonymous requests, RBAC denies' "$FINDINGS_FILE"
    ANON=000; _run
    grep -q $'^WARN\t.*Could not check anonymous access' "$FINDINGS_FILE"
}

@test "k8s: etcd encryption is OK only when every API server has the flag" {
    _first_checks_only
    APISERVER='a ["kube-apiserver","--anonymous-auth=false"] '; _run
    _has "etcd encryption at rest not confirmed"
    APISERVER=""; _run
    _has "etcd encryption at rest not confirmed"
    # The reload flag alone turns nothing on
    APISERVER='a ["kube-apiserver","--encryption-provider-config-automatic-reload=true"] '; _run
    _has "etcd encryption at rest not confirmed"
    APISERVER=$'a ["x","--encryption-provider-config=/e"] \nb ["x"] '; _run
    _has "etcd encryption at rest not confirmed"
    APISERVER='a ["kube-apiserver"] ["--encryption-provider-config","/e"]'; _run
    _has "etcd encryption provider configured"
}

@test "k8s: etcd encryption that nothing shows is for a person to check" {
    _first_checks_only
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/finding.sh"
    _etcd() { : > "$FINDINGS_FILE.meta"; _run; grep k8s.etcd "$FINDINGS_FILE.meta" | cut -f2-4; }
    APISERVER=""; [ "$(_etcd)" = $'k8s.etcd.encryption_at_rest\tmanual\tcluster/prod' ]
    APISERVER='a ["kube-apiserver"] '; [ "$(_etcd)" = $'k8s.etcd.encryption_at_rest\tfail\tcluster/prod' ]
    DENY=pods; _run; grep -q $'k8s.pods.privileged\terror\tcluster/prod' "$FINDINGS_FILE.meta"
}

@test "k8s: OpenShift encryption type identity means not encrypted" {
    _first_checks_only
    APISERVER="" OPENSHIFT=identity; _run
    _has "etcd encryption at rest not confirmed"
    OPENSHIFT=aescbc; _run
    _has "etcd encryption provider configured"
}

@test "k8s: an unset token automount field counts as enabled" {
    _first_checks_only
    SA=$'demo\t\nsafe\tfalse\nopen\ttrue\nkube-system\t'
    _run
    _has "Default SA token automount enabled in namespace: demo "
    _has "Default SA token automount enabled in namespace: open "
    [ "$(grep -c 'automount enabled' "$FINDINGS_FILE")" -eq 2 ]
}

@test "k8s: findings keep their messages, levels and IDs" {
    _first_checks_only
    BINDINGS=$'cluster-admin\tGroup/system:masters \nci-deployer\tServiceAccount/ci '
    PRIV=$'demo/bad\ttrue ' HOSTNET=demo/bad HOSTPID=demo/bad ENVS=$'demo/bad\ts1 \ndemo/good\t '
    NETPOL="" LABELS=$'demo\t{}' ANON=200 SA=$'demo\t' APISERVER=""
    _run
    # IDs are what anzen.accept and the history refer to: they must not change
    diff <(grep -v '^OK' "$FINDINGS_FILE" | cut -f1,3,4) - <<'EOF'
WARN	[k8s] API server responds to unauthenticated requests	container-security-dd759656
WARN	[k8s] cluster-admin binding: ci-deployer (ServiceAccount/ci )	container-security-dde2fe45
FAIL	[k8s] Privileged pod: demo/bad  [CIS 5.2.1]	container-security-63a1386d
FAIL	[k8s] Pod uses hostNetwork: demo/bad  [CIS 5.2.4]	container-security-f82ae554
FAIL	[k8s] Pod uses hostPID: demo/bad  [CIS 5.2.2]	container-security-38375696
WARN	[k8s] Secrets as env vars in demo/bad: s1   [CIS 5.4.1]	container-security-d2d21d7a
WARN	[k8s] Default SA token automount enabled in namespace: demo  [CIS 5.1.6]	container-security-fb96e7fb
WARN	[k8s] No NetworkPolicy in namespace: demo  [CIS 5.3.2]	container-security-574ab3a0
WARN	[k8s] No Pod Security Standard label on namespace: demo  [CIS 5.2]	container-security-2b53b218
WARN	[k8s] etcd encryption at rest not confirmed  [CIS 1.2.31]	container-security-89968b4b
EOF
}

# _cp COMPONENT FLAG... — a control plane pod as the template prints it
_cp() { printf 'P\t"%s"\t"%s"\n"%s"\n' "$1" "$1" "$1"; shift; printf '"%s"\n' "$@"; echo E; }

_lines() { grep -E "^(WARN|FAIL|INFO)" "$FINDINGS_FILE" | cut -f1,3 | grep -E -- "$1"; }

@test "k8s rbac: roles and bindings with too many rights" {
    _K8S_CLUSTER=prod
    BAD=true; _part rbac
    diff <(_lines 'Role' | sort) - <<'EOF'
FAIL	[k8s] ClusterRole/system:evil allows everything (wildcard groups, resources and verbs)
FAIL	[k8s] ClusterRoleBinding/cluster-admin gives cluster-admin to User eve
FAIL	[k8s] ClusterRoleBinding/everybody gives ClusterRole/view to requests without a login (User system:anonymous)
WARN	[k8s] Built-in ClusterRole/admin has a right that is not in the Kubernetes defaults: wildcard
WARN	[k8s] Built-in ClusterRole/system:controller:clusterrole-aggregation-controller is given to User mallory by ClusterRoleBinding/borrowed
WARN	[k8s] ClusterRole/debugger can change running pods (debug container or another image)
WARN	[k8s] ClusterRole/empty-name can read all secrets in its scope
WARN	[k8s] ClusterRole/extra-admin uses a wildcard for resources or verbs
WARN	[k8s] ClusterRole/extra-view can read all secrets in its scope
WARN	[k8s] ClusterRole/new%nline can raise rights (escalate, bind or impersonate)
WARN	[k8s] ClusterRole/new%nline can read all secrets in its scope
WARN	[k8s] ClusterRole/new%nline can run commands in pods (exec or attach)
WARN	[k8s] ClusterRole/patcher can change running pods (debug container or another image)
WARN	[k8s] ClusterRole/view can read all secrets in its scope
WARN	[k8s] ClusterRoleBinding/all-admin gives broad rights (ClusterRole/admin) to User carol
WARN	[k8s] ClusterRoleBinding/everybody gives ClusterRole/view to every login (Group system:authenticated)
WARN	[k8s] ClusterRoleBinding/everybody gives ClusterRole/view to every service account (Group system:serviceaccounts:demo)
WARN	[k8s] ClusterRoleBinding/kubelets gives broad rights (ClusterRole/system:kubelet-api-admin) to User karl
WARN	[k8s] Role/demo/ci can change running pods (debug container or another image)
WARN	[k8s] Role/demo/ci can start pods
WARN	[k8s] Role/demo/ci uses a wildcard for resources or verbs
WARN	[k8s] RoleBinding/demo/ci gives Role/demo/ci to a default service account (ServiceAccount demo/default)
WARN	[k8s] RoleBinding/demo/ci gives Role/demo/ci to a default service account (ServiceAccount open/default)
WARN	[k8s] RoleBinding/demo/demo-admin gives broad rights (ClusterRole/cluster-admin) to User dave
WARN	[k8s] RoleBinding/kube-system/hidden-admin gives broad rights (ClusterRole/cluster-admin) to User mallory
WARN	[k8s] RoleBinding/kube-system/ks-edit gives broad rights (ClusterRole/edit) to User erin
EOF
}

@test "k8s rbac: no OK when one of the four lists could not be read" {
    _K8S_CLUSTER=prod
    local r
    for r in clusterroles roles clusterrolebindings rolebindings; do
        DENY=$r; _part rbac
        _has "Could not check rights in $r"
        run grep -E $'^OK\t.*(role|rights|cluster-admin bindings have)' "$FINDINGS_FILE"
        [ "$status" -eq 1 ]
    done
}

@test "k8s pods: findings are per workload and per namespace" {
    _K8S_CLUSTER=prod
    BAD=true; _part pod
    diff <(_lines 'demo/(Deploy|Pod|Rollout)|in namespace demo|kube-system work') - <<'EOF'
FAIL	[k8s] demo/Pod/ipc-1 uses hostIPC
WARN	[k8s] demo/Deployment/web adds capabilities: NET_RAW
FAIL	[k8s] demo/Deployment/web adds dangerous capabilities: SYS_ADMIN
FAIL	[k8s] demo/Deployment/web can reach the container runtime socket: /var/run
WARN	[k8s] demo/Deployment/web mounts host paths: /srv/da%nta
FAIL	[k8s] demo/Deployment/web mounts sensitive host paths: /etc
WARN	[k8s] demo/Pod/envs has secrets as env vars (envFrom, or in an init container): all-keys, init-key
FAIL	[k8s] demo/Rollout/shop uses hostIPC
INFO	[k8s] Images with a tag but no digest in namespace demo (2 workloads)
WARN	[k8s] Images without a fixed version (latest or no tag) in namespace demo (2 workloads)
WARN	[k8s] No memory limit in namespace demo (6 workloads)
WARN	[k8s] allowPrivilegeEscalation is not false in namespace demo (6 workloads)
WARN	[k8s] Containers may run as root in namespace demo (6 workloads)
WARN	[k8s] No seccomp profile in namespace demo (6 workloads)
INFO	[k8s] kube-system workloads with access to the host, compare them with your installation: Pod/etcd-cp1 (host network); Pod/kube-apiserver-cp1 (host network); Pod/sys (host network, privileged)
EOF
    # The pod with all settings right is in no finding
    run _lines 'safe'
    [ "$status" -eq 1 ]
}

@test "k8s pods: container settings win over pod settings, static pods lose the node name" {
    _K8S_CLUSTER=prod
    # P NS NAME OWNER HASH NET PID IPC MEMORY NONROOT USER SECCOMP
    # C IMAGE PRIVILEGED ESCALATION NONROOT USER SECCOMP CAPS MEMORY
    local d='"x@sha256:0"'
    PODS=$'P\ta\tp1\t"DaemonSet"/"agent"\t\t\t\t\t1Gi\ttrue\t1000\tRuntimeDefault\nC\t'$d$'\t\tfalse\t\t0\tUnconfined\t\t'
    PODS+=$'\nP\tkube-system\tproxy-node-1\t"Node"/"node-1"\t\ttrue\t\t\t\t\t\t\nC\t'$d$'\t\t\t\t\t\t\t\nV\t"/run/containerd/containerd.sock"'
    _part pod
    diff <(_lines 'in namespace|kube-system work') - <<'EOF'
WARN	[k8s] Containers may run as root in namespace a (1 workloads)
WARN	[k8s] No seccomp profile in namespace a (1 workloads)
INFO	[k8s] kube-system workloads with access to the host, compare them with your installation: StaticPod/proxy (host network, runtime socket)
EOF
}

@test "k8s pods: host paths that hold the runtime socket or system data" {
    local p
    _path() { PODS=$'P\ta\tp\t\t\t\t\t\t\t\t\t\nV\t"'"$1"'"'; _part pod; }
    _K8S_CLUSTER=prod
    for p in / /run /var/run/ //run/./ /run/k3s/containerd /var/run/docker.sock /srv/crio.sock; do
        _path "$p"; _has "a/Pod/p can reach the container runtime socket"
    done
    for p in /etc/kubernetes /var/lib/kubelet /var /proc /root/.ssh /var/lib/etcd/member; do
        _path "$p"; _has "a/Pod/p mounts sensitive host paths"
    done
    for p in /srv/data /var/log/app /runner /etcd-backup; do
        _path "$p"; _has "a/Pod/p mounts host paths"
    done
}

@test "k8s network: exposed services, ingress without TLS, default deny" {
    _K8S_CLUSTER=prod
    BAD=true; _part network
    diff <(_lines 'Service |Ingress |default deny') - <<'EOF'
WARN	[k8s] Service reachable from outside the cluster: demo/half (LoadBalancer)
WARN	[k8s] Service demo/lb limits the sources of its load balancer, but not of its node ports
INFO	[k8s] Service demo/no-node-port is a LoadBalancer for listed sources only: 192.0.2.0/24
WARN	[k8s] Service reachable from outside the cluster: demo/np (NodePort)
WARN	[k8s] Ingress without TLS: demo/plain
WARN	[k8s] No default deny for Egress in namespace: any-ip
WARN	[k8s] No default deny for Egress in namespace: any-ns
WARN	[k8s] No default deny for Egress in namespace: any-port
WARN	[k8s] No default deny for Egress in namespace: demo
WARN	[k8s] No default deny for Ingress in namespace: any-ip
WARN	[k8s] No default deny for Ingress in namespace: any-ns
WARN	[k8s] No default deny for Ingress in namespace: any-port
WARN	[k8s] No default deny for Ingress in namespace: demo
WARN	[k8s] No default deny for Ingress in namespace: half
WARN	[k8s] No default deny for Ingress in namespace: open
EOF
}

@test "k8s: steps that change the cluster are held back in remediate.sh" {
    BINDINGS=$'ci-deployer\tServiceAccount/ci ' SA=$'demo\t' LABELS=$'demo\t{}'
    _first_checks_only; _run
    source "$ANZEN_DIR/lib/remediate.sh"
    generate_remediate_script "$BATS_TEST_TMPDIR/r.sh" >/dev/null
    grep -q '^#   kubectl .*kubectl delete clusterrolebinding' "$BATS_TEST_TMPDIR/r.sh"
    grep -q '^#   kubectl patch serviceaccount default' "$BATS_TEST_TMPDIR/r.sh"
    grep -q '^#   kubectl label --dry-run=server namespace demo' "$BATS_TEST_TMPDIR/r.sh"
    run grep -E '^[^#]*kubectl ' "$BATS_TEST_TMPDIR/r.sh"
    [ "$status" -eq 1 ]
}

@test "k8s control plane: from 1.36 an unset audit log limit is enough" {
    local n
    _limits() { VER=$1; _part control_plane; _lines 'audit-log-max' | grep -c '^WARN' || true; }
    BAD=true
    [ "$(_limits v1.35.9)" -eq 3 ]
    [ "$(_limits v1.36.0)" -eq 0 ]
    [ "$(_limits v1.37.1+k3s1)" -eq 0 ]
    [ "$(_limits v2.0.0)" -eq 0 ]
    # Not known: still reported, and the remedy says so
    for n in "" garbage v1.x; do [ "$(_limits "$n")" -eq 3 ]; done
    VER=""; _part control_plane; _has "From Kubernetes 1.36 the default is enough"
    # The path has no default
    VER=v1.36.0; _part control_plane; _has "--audit-log-path is set"
    # A value that is set counts, also when it is too low
    _low() { _cp kube-apiserver --audit-log-maxage=5 | _k8s_flag_scan yes | grep 'audit_log_age'; }
    [[ "$(_low)" == *bad* ]]
}

@test "k8s control plane: kubeadm flags" {
    _K8S_CLUSTER=prod
    BAD=true; _part control_plane
    diff <(_lines 'expected setting|Flags not') - <<'EOF'
WARN	[k8s] kube-apiserver does not have the expected setting: --kubelet-certificate-authority is set
WARN	[k8s] kube-apiserver does not have the expected setting: --profiling=false
WARN	[k8s] kube-apiserver does not have the expected setting: --audit-log-path is set
WARN	[k8s] kube-apiserver does not have the expected setting: --audit-log-maxage of at least 30 days
WARN	[k8s] kube-apiserver does not have the expected setting: --audit-log-maxbackup of at least 10 files
WARN	[k8s] kube-apiserver does not have the expected setting: --audit-log-maxsize of at least 100 MB
WARN	[k8s] kube-scheduler does not have the expected setting: --profiling=false
INFO	[k8s] Flags not checked, no such pods in kube-system: kube-controller-manager (managed cluster, k3s or run outside the cluster)
EOF
    # A flag and its value as two arguments
    grep -q $'^OK\t.*etcd: --peer-key-file is set' "$FINDINGS_FILE"
}

@test "k8s control plane: every API server has to pass, a mode file is not judged" {
    _K8S_CLUSTER=prod
    CONTROL=$(_cp kube-apiserver --authorization-mode=Node,RBAC; _cp kube-apiserver --authorization-mode=RBAC,AlwaysAllow)
    _part control_plane
    _has "expected setting: --authorization-mode without AlwaysAllow"
    _has "expected setting: --authorization-mode with Node"
    _has "[k8s] kube-apiserver: --authorization-mode with RBAC"
    CONTROL=$(_cp kube-apiserver --secure-port=6443); _part control_plane
    _has "expected setting: --authorization-mode without AlwaysAllow"
    CONTROL=$(_cp kube-apiserver --authorization-config=/etc/authz.yaml); _part control_plane
    grep -q $'^INFO\t.*from a file, check there: --authorization-mode with RBAC' "$FINDINGS_FILE"
}

@test "k8s control plane: flags are read the way the programs read them" {
    _K8S_CLUSTER=prod
    # "_" is "-"; a list given twice is joined
    CONTROL=$(_cp kube-apiserver --token_auth_file=/t --authorization-mode=AlwaysAllow --authorization-mode=Node,RBAC)
    _part control_plane
    _has "expected setting: no --token-auth-file"
    _has "expected setting: --authorization-mode without AlwaysAllow"
    _has "[k8s] kube-apiserver: --authorization-mode with RBAC"
    # etcd takes one dash, and more than one word for true
    CONTROL=$(_cp etcd -auto-tls -peer-auto-tls=T --client-cert-auth); _part control_plane
    _has "etcd does not have the expected setting: --auto-tls is not on"
    _has "etcd does not have the expected setting: --peer-auto-tls is not on"
    _has "[k8s] etcd: --client-cert-auth=true"
    # Only "=" gives a switch a value
    CONTROL=$(_cp kube-scheduler --profiling false); _part control_plane
    _has "kube-scheduler does not have the expected setting: --profiling=false"
}

@test "k8s control plane: a pod that does not show its flags is for a person to check" {
    _K8S_CLUSTER=prod
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/finding.sh"
    local pod
    for pod in $'P\t"etcd"\t"etcd"\n"sh"\n"-c"\n"etcd --auto-tls"\nE' \
        $'P\t"etcd"\t"etcd"\nE' \
        $'P\t"etcd"\t"proxy"\n"proxy"\n"--cert-file=x"\nE' \
        $'P\t"etcd"\t"etcd"\n"etcd"\n"--auto-tls=$(TLS)"\nE' \
        $'P\t"etcd"\t"etcd"\nN\t"ETCD_CONFIG_FILE"\n"etcd"\n"--name=a"\nE' \
        "$(_cp etcd --config-file=/etc/etcd.yaml)"
    do
        CONTROL=$pod; : > "$FINDINGS_FILE.meta"; _part control_plane
        _has "Flags not checked, the pod does not show them (script, variables or a configuration file): etcd"
        grep -q $'k8s.control_plane.visible\tmanual\t' "$FINDINGS_FILE.meta"
        run grep -c "etcd: --\|etcd does not" "$FINDINGS_FILE"
        [ "$output" -eq 0 ]
    done
    CONTROL=$'P\t"etcd"\t"etcd"\nN\t"ETCD_AUTO_TLS"\n"etcd"\n"--name=a"\nE'; _part control_plane
    _has "etcd takes this setting from a file or its environment, check there: --auto-tls is not on"
}

@test "k8s: no OK about cluster-admin when a RoleBinding gives it" {
    BAD=true; _run
    _has "RoleBinding/kube-system/hidden-admin gives broad rights (ClusterRole/cluster-admin)"
    run grep "No unexpected cluster-admin bindings" "$FINDINGS_FILE"
    [ "$status" -eq 1 ]
}

@test "k8s: a newline in a name forges no record and no command" {
    _first_checks_only
    # As the template prints them: name "x<newline>victim<tab>User/y"
    BINDINGS=$'"x\\nvictim\\tUser/y"\tUser/"al\\nvictim2\\tUser/z" \n"dom"\tUser/"CORP\\\\al" '
    _run
    [ "$(grep -c '^WARN.*cluster-admin binding' "$FINDINGS_FILE")" -eq 2 ]
    _has 'cluster-admin binding: x%nvictim%tUser/y (User/al%nvictim2%tUser/z )'
    _has 'cluster-admin binding: dom (User/CORP\al )'
    [ "$(grep -c 'kubectl delete' "$FINDINGS_FILE")" -eq 1 ]
}

@test "k8s: no OK about environment variables with envFrom or in an init container" {
    BAD=true; _run
    _has "demo/Pod/envs has secrets as env vars"
    run grep "No secrets exposed" "$FINDINGS_FILE"
    [ "$status" -eq 1 ]
}

@test "k8s pods: a remedy for thousands of workloads stays short" {
    _K8S_CLUSTER=prod
    PODS=$(awk 'BEGIN { for (i = 1; i <= 1200; i++) {
        printf "P\ta\tworkload-with-a-long-name-to-fill-the-list-of-names-in-the-remedy-of-this-finding-and-then-more-text-%d\t\t\t\t\t\t1Gi\ttrue\t1\tRuntimeDefault\n", i
        print "C\t\"x@sha256:0\"\t\t\t\t\t\t\t\t" } }')
    _part pod
    grep 'allowPrivilegeEscalation is not false in namespace a (1200 workloads)' "$FINDINGS_FILE" | cut -f5 > "$FINDINGS_FILE.tmp"
    grep -q 'and 1150 more' "$FINDINGS_FILE.tmp"
}

@test "k8s: an awk that fails is not a pass" {
    awk() { return 2; }
    BAD=true; _run || true
    unset -f awk
    _has "Could not evaluate roles and bindings"
    _has "Could not evaluate pods"
    _has "Could not evaluate control plane flags"
    run grep -E $'^OK\t.*(No role|runtime socket|kube-apiserver|deny)' "$FINDINGS_FILE"
    [ "$status" -eq 1 ]
}

@test "k8s: every finding names a check, and checks.tsv finds the same one by message" {
    f_check() { printf 'CHECK\t%s\n' "$1" >> "$FINDINGS_FILE"; }
    local all; all=$(mktemp)
    for BAD in true false; do for DENY in "" all; do ANON=403 _run; cat "$FINDINGS_FILE" >> "$all"; done; done
    DENY="" PRIV=$'demo/bad\ttrue ' HOSTNET=demo/bad HOSTPID=demo/bad ENVS=$'demo/bad\ts1 ' NETPOL=""
    LABELS=$'demo\t{}' SA=$'demo\t' APISERVER="" BINDINGS=$'x\tUser/y '; _run; cat "$FINDINGS_FILE" >> "$all"
    run awk -F'\t' '
        FILENAME != ARGV[2] { if ($0 !~ /^#/ && "Container Security" ~ ("^(" $1 ")$")) { re[++n] = tolower($2); id[n] = $3 } next }
        $1 == "CHECK" { want = $2; next }
        {
            got = ""; for (i = 1; i <= n; i++) if (tolower($3) ~ re[i]) { got = id[i]; break }
            if (got != want) print want " but by message " got ": " $3
            want = "none"
        }' "$ANZEN_DIR/lib/data/checks.tsv" "$all"
    rm -f "$all"
    echo "$output"
    [ "$status" -eq 0 ] && [ -z "$output" ]
}

@test "k8s: the cluster name comes from the context, then the kubeconfig" {
    [ "$(_k8s_cluster)" = prod ]
    kubectl() { [ "$1 $2" = "config view" ] && printf 'k8s\n'; }
    [ "$(_k8s_cluster)" = k8s ]
    kubectl() { return 1; }
    [ "$(_k8s_cluster)" = unnamed ]
}
