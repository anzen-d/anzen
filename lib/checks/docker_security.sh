#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/docker_security.sh — Container runtime security dispatcher
# Sources runtime-specific checks from lib/checks/runtimes/

run_docker_security_check() {
    section "Container Security"

    # Source all runtime check files
    local rt_dir="$ANZEN_DIR/lib/checks/runtimes"
    for rt_file in "$rt_dir"/*.sh; do
        # shellcheck source=/dev/null
        [ -f "$rt_file" ] && source "$rt_file"
    done

    local found_any=false

    # ── OCI-compatible runtimes (docker/podman/nerdctl share same CLI) ─────────
    for rt in docker podman nerdctl; do
        command -v "$rt" &>/dev/null || continue
        if ! "$rt" info &>/dev/null; then
            # With no socket the daemon is off; with one, containers may be
            # running that this user cannot see
            if [ "$rt" = docker ] && [ -S /var/run/docker.sock ]; then
                f_status error
                f_evidence command "docker info" "exit status not 0, /var/run/docker.sock exists"
                warn "[docker] Could not check the containers: docker info failed"
                remedy "# run the audit as root, and check the daemon with: docker info"
            fi
            continue
        fi
        found_any=true
        info "Runtime detected: $rt"
        _oci_daemon_checks  "$rt"
        _oci_container_checks "$rt"
        _oci_sshole_checks "$rt"
    done

    # ── LXD ───────────────────────────────────────────────────────────────────
    if command -v lxc &>/dev/null && lxc list &>/dev/null 2>&1; then
        found_any=true
        info "Runtime detected: LXD"
        _lxd_checks
    elif command -v lxc-ls &>/dev/null; then
        found_any=true
        info "Runtime detected: LXC"
        _lxc_checks
    fi

    # ── Kubernetes ────────────────────────────────────────────────────────────
    # /version answers any login; cluster-info needs to list services in
    # kube-system, so with few rights the whole cluster was skipped in silence
    if command -v kubectl &>/dev/null && kubectl get --raw /version &>/dev/null; then
        found_any=true
        info "Runtime detected: Kubernetes"
        _k8s_checks
    elif command -v kubectl &>/dev/null && kubectl config current-context &>/dev/null; then
        # A login that ran out, or a cluster that is off: not the same as no cluster
        f_status error
        f_evidence command "kubectl get --raw /version" "exit status not 0"
        info "Kubernetes is configured for kubectl, but the cluster gave no answer — not checked"
    fi

    # ── Low-level runtimes (informational only) ───────────────────────────────
    for rt in ctr runc kata-runtime; do
        command -v "$rt" &>/dev/null && info "Low-level runtime present: $rt"
    done

    [ "$found_any" = "false" ] && info "No container runtime found — skipping"
}
