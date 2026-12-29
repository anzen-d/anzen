# Kubernetes audit

The `docker_security` module audits a cluster when `kubectl` is installed and
reaches an API server. It only runs `kubectl get` and one request to the API
server without a login. It never runs a command in a pod and creates nothing.

A check that could not run (missing right, timeout) is a WARN "Could not
check ...", never an OK. In the v2 report its status is `error`.

## Needed rights

This role is enough for all checks. It cannot read secrets.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: anzen-audit
rules:
  - apiGroups: [""]
    resources: [namespaces, pods, serviceaccounts, services]
    verbs: [list]
  - apiGroups: [networking.k8s.io]
    resources: [networkpolicies, ingresses]
    verbs: [list]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [clusterroles, clusterrolebindings, roles, rolebindings]
    verbs: [list]
  # OpenShift only: encryption at rest
  - apiGroups: [config.openshift.io]
    resources: [apiservers]
    verbs: [get]
```

Bind it to the login of the audit, for example a service account:

```bash
kubectl create namespace anzen
kubectl create serviceaccount anzen-audit -n anzen
kubectl create clusterrolebinding anzen-audit --clusterrole=anzen-audit --serviceaccount=anzen:anzen-audit
```

The built-in role `view` is not a replacement: it cannot list roles and
bindings. Pod definitions can hold passwords as plain environment values, so
treat this login as confidential. Anzen reads the names of referenced secrets
only and writes no values.

In the v2 report the cluster is the asset `cluster/<context name>`. kubeadm
names every context `kubernetes-admin@kubernetes`: rename it
(`kubectl config rename-context`) when you audit several clusters.

## Benchmark version

Section numbers are from the **CIS Kubernetes Benchmark 2.0** (Kubernetes 1.34
and 1.35), checked in the `cis-2.0` files of
[kube-bench](https://github.com/aquasecurity/kube-bench/tree/main/cfg/cis-2.0).
Older messages end with a number from another version, such as `[CIS 5.2.1]`.
They stay as they are, because the finding ID depends on the text; the table
has the right number. "-" means that the benchmark has no section for it.

This is not a complete CIS assessment: files on the nodes and the kubelet
settings are not read.

## Checks

### Access and rights

| Check ID | What is reported | CIS |
|----------|------------------|-----|
| `k8s.api.anonymous_access` | The API server answers a request without a login | 1.2.1 |
| `k8s.rbac.cluster_admin_binding` | Bindings to `cluster-admin` other than the built-in ones | 5.1.1 |
| `k8s.rbac.admin_subject` | Subjects added to a built-in `cluster-admin` binding | 5.1.1 |
| `k8s.rbac.full` | Roles with wildcard groups, resources and verbs | 5.1.3 |
| `k8s.rbac.wildcard` | Roles with a wildcard for resources or verbs | 5.1.3 |
| `k8s.rbac.secrets` | Roles that read secrets, unless limited with `resourceNames`. An empty name is no limit: it allows listing them all | 5.1.2 |
| `k8s.rbac.escalate` | Roles with `escalate`, `bind` or `impersonate` | 5.1.8 |
| `k8s.rbac.pods` | Roles that create pods, or create or change a Deployment, Job or another workload | 5.1.4 |
| `k8s.rbac.exec` | Roles with `pods/exec` or `pods/attach` | - |
| `k8s.rbac.change` | Roles that update or patch pods or `pods/ephemeralcontainers`: another image or a debug container in a running pod | - |
| `k8s.rbac.broad` | `admin`, `edit` or `system:kubelet-api-admin` for the whole cluster, `cluster-admin` in any RoleBinding, `admin` or `edit` in `kube-system` | - |
| `k8s.rbac.changed` | Built-in roles with one of these rights that is not in the defaults | - |
| `k8s.rbac.borrowed` | Built-in system roles bound to anything but their own component | - |
| `k8s.rbac.anonymous`, `.authenticated`, `.all_sa` | Rights for `system:anonymous` and `system:unauthenticated`, for every login, for all service accounts | - |
| `k8s.rbac.default_sa` | Rights for a `default` service account | 5.1.5 |
| `k8s.service_accounts.default_token` | `default` service accounts that mount their token | 5.1.5 |

**Built-in roles.** Kubernetes marks its own roles with the label
`kubernetes.io/bootstrapping=rbac-defaults` and the prefix `system:`. Anybody
who can create a role can set both, so anzen uses neither. It has a list of the
built-in role names with the rights each needs, checked against the Kubernetes
1.28 to 1.38 sources. A role is left out only when it is on the list and has no
other right of this table. Kubernetes restores rights that are missing from a
built-in role at start, but does not remove rights that somebody added.
Roles that a distribution adds (k3s, a cloud provider, an operator) are
reported: check them once and add them to `anzen.accept`.

Not judged: other rights, such as `nodes/proxy`, creating service account
tokens or changing webhooks, and rights added to `system:discovery` and
similar roles outside this table.

### Pods

One finding per workload (Deployment, DaemonSet, CronJob...), not per replica.
Settings that many workloads miss are one finding per namespace; the first 50 names are
in the remedy. The checks marked * are older and report each pod.

| Check ID | What is reported | CIS |
|----------|------------------|-----|
| `k8s.pods.privileged` * | Privileged containers, with init and ephemeral containers | 5.2.2 |
| `k8s.pods.host_pid` *, `.host_ipc`, `.host_network` * | Shared host namespaces | 5.2.3, 5.2.4, 5.2.5 |
| `k8s.pods.runtime_socket` | hostPath with the socket of Docker, containerd, CRI-O or Podman, or its directory | 5.2.11 |
| `k8s.pods.host_path_sensitive`, `.host_path` | hostPath of system directories, and all others | 5.2.11 |
| `k8s.pods.capability_dangerous`, `.capability` | Added capabilities, except `NET_BIND_SERVICE` | 5.2.9 |
| `k8s.pods.privilege_escalation` | `allowPrivilegeEscalation` is not `false` | 5.2.6 |
| `k8s.pods.root` | No `runAsNonRoot: true` and no user above 0 | 5.2.7 |
| `k8s.pods.seccomp` | No seccomp profile, or `Unconfined` | 5.6.2 |
| `k8s.pods.memory_limit` | No memory limit. CPU limits are not asked for: a missing one slows neighbours, it does not kill them | - |
| `k8s.pods.image_latest`, `.image_digest` | Images with `latest` or no tag; images without a digest (INFO) | - |
| `k8s.pods.secrets_in_env` * | Secrets in environment variables. `envFrom` and init containers are reported per workload | 5.4.1 |
| `k8s.namespaces.pod_security` | Namespaces without a Pod Security Standard label | 5.2.1 |

**kube-system.** The network, storage and proxy parts of a cluster run there
and need the host, so findings would be the same on every cluster. They are not
hidden: one INFO line names each workload in `kube-system` with access to the
host (privileged, host namespaces, runtime socket, sensitive paths, dangerous
capabilities). In the v2 report its status is `manual`. The line and its ID
change when such a workload is added. Other pod settings are not judged there.

A kubelet with `seccompDefault: true` gives a profile to pods without one. That
setting is not visible here, and the pods are still reported.

### Network

| Check ID | What is reported | CIS |
|----------|------------------|-----|
| `k8s.network.exposed_service` | Services of type NodePort or LoadBalancer; INFO when `loadBalancerSourceRanges` limits the sources and there are no node ports: kube-proxy does not apply the ranges to node ports. A range wider than /8 (IPv6: /7) is no limit | - |
| `k8s.network.ingress_tls` | Ingresses without `spec.tls` | - |
| `k8s.namespaces.network_policy` | Namespaces without any NetworkPolicy | 5.3.2 |
| `k8s.network.default_deny_ingress`, `.default_deny_egress` | Namespaces with policies, but none that covers all pods, or with one that allows any address or every namespace on all ports. A rule for some ports, such as DNS, is accepted | 5.3.2 |

Not seen: Gateway API routes, policies of Calico or Cilium in their own
formats, and whether the network plugin enforces policies (CIS 5.3.1).

### Control plane

On kubeadm clusters the flags of the control plane pods are compared with the
benchmark. Every pod of a component must pass.

| Component | Sections |
|-----------|----------|
| `kube-apiserver` | 1.2.2, 1.2.4 to 1.2.8, 1.2.10, 1.2.12 to 1.2.19, 1.2.21 to 1.2.26 |
| `kube-controller-manager` | 1.3.2 to 1.3.5, 1.3.7 |
| `kube-scheduler` | 1.4.1, 1.4.2 |
| `etcd` | 2.1 to 2.6 |
| Encryption at rest (`k8s.etcd.encryption_at_rest`) | 1.2.27 |

Managed clusters and k3s do not show these pods. That is an INFO line with the
status `not_applicable` in the v2 report, never an OK: use the benchmark of the
provider or run kube-bench on the node. Encryption at rest is a WARN there, with
the status `manual`.

Flags are read as the programs read them: `_` is `-`, a repeated list is joined,
etcd takes one dash. When a pod does not show its flags (a script, `$(VARIABLE)`,
etcd `--config-file`), or takes one setting from a file or an `ETCD_` variable,
the line is INFO with the status `manual`.
