#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_k8s.bats — Kubernetes checks against a stubbed kubectl.
# The stub fails like the real one: denied resources, a missing resource type
# and "get NAME --all-namespaces" all exit 1 with nothing on stdout.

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
    OPENSHIFT="" APISERVER='kube-apiserver-a ["kube-apiserver","--encryption-provider-config=/etc/enc.yaml"] '
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

curl() { printf '%s' "$ANON"; }

kubectl() {
    case "$*" in
        "config view"*) printf 'https://k8s.example.com:6443'; return ;;
        "get --raw /version") [ "$DENY" != unreachable ]; return ;;
        cluster-info) [ -z "$DENY" ]; return ;;
    esac
    [ "$1" = get ] || return 1
    if [ "$DENY" = all ] || [ "$DENY" = "$2" ]; then
        echo "Error from server (Forbidden)" >&2; return 1
    fi
    case "$*" in
        "get serviceaccount"*" default "*--all-namespaces*) return 1 ;;
        "get apiserver"*) [ -n "$OPENSHIFT" ] && printf '%s' "$OPENSHIFT" ;;
        *component=kube-apiserver*) printf '%s' "$APISERVER" ;;
        *clusterrolebindings*) printf '%s' "$BINDINGS" ;;
        *securityContext.privileged*) printf '%s' "$PRIV" ;;
        *hostNetwork*) printf '%s' "$HOSTNET" ;;
        *hostPID*) printf '%s' "$HOSTPID" ;;
        *secretKeyRef*) printf '%s' "$ENVS" ;;
        *serviceaccounts*) printf '%s' "$SA" ;;
        *networkpolicies*) printf '%s' "$NETPOL" ;;
        *metadata.labels*) printf '%s' "$LABELS" ;;
        *namespaces*) printf '%s' "$NAMESPACES" ;;
        *) return 1 ;;
    esac
}

_run() { : > "$FINDINGS_FILE"; _k8s_checks >/dev/null; }
_has() { grep -qF -- "$1" "$FINDINGS_FILE"; }

@test "k8s: a clean cluster gives ten OK and nothing else" {
    _run
    [ "$(grep -c '^OK' "$FINDINGS_FILE")" -eq 10 ]
    [ "$(grep -vc '^OK' "$FINDINGS_FILE")" -eq 0 ]
}

@test "k8s: no rights on the cluster never reads as OK" {
    DENY=all
    _run
    # Only the anonymous request does not depend on the rights of the login
    [ "$(grep '^OK' "$FINDINGS_FILE" | cut -f3)" = "[k8s] API server requires authentication" ]
    [ "$(grep -c '^WARN.*Could not check' "$FINDINGS_FILE")" -eq 8 ]
    _has "etcd encryption at rest not confirmed"
}

@test "k8s: one denied resource only affects its own checks" {
    DENY=pods
    _run
    [ "$(grep -c 'Could not check.*kubectl get pods failed' "$FINDINGS_FILE")" -eq 4 ]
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
}

@test "k8s: anonymous access is judged by a request without credentials" {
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

@test "k8s: OpenShift encryption type identity means not encrypted" {
    APISERVER="" OPENSHIFT=identity; _run
    _has "etcd encryption at rest not confirmed"
    OPENSHIFT=aescbc; _run
    _has "etcd encryption provider configured"
}

@test "k8s: an unset token automount field counts as enabled" {
    SA=$'demo\t\nsafe\tfalse\nopen\ttrue\nkube-system\t'
    _run
    _has "Default SA token automount enabled in namespace: demo "
    _has "Default SA token automount enabled in namespace: open "
    [ "$(grep -c 'automount enabled' "$FINDINGS_FILE")" -eq 2 ]
}

@test "k8s: findings keep their messages, levels and IDs" {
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
