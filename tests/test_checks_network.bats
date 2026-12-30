#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_checks_network.bats — rpcbind finding of lib/checks/network.sh

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/utils.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/checks/network.sh"
    _svc_public_tcp() { [ "$1" = 111 ]; }
    ss() { :; }
}

teardown() { rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp"; }

@test "network: exposed rpcbind is disabled with its socket, but kept on a host with an NFS mount" {
    findmnt() { :; }
    run_network_check > /dev/null
    grep -q "^WARN	.*RPC portmapper (111) exposed.*disable --now rpcbind.socket rpcbind.service" "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    findmnt() { echo /mnt/nas; }
    run_network_check > /dev/null
    grep -q "^WARN	.*RPC portmapper (111) exposed.*	# NFS is mounted here" "$FINDINGS_FILE"
}

# _nft: run the check with RULES as the nft ruleset and no other firewall
_nft() {
    : > "$FINDINGS_FILE"
    command() { case "$2" in ufw|firewall-cmd) return 1 ;; esac; builtin command "$@"; }
    nft() { echo "$RULES"; }; iptables() { :; }; findmnt() { :; }
    run_network_check > /dev/null
}

@test "network: nftables without a rule that drops is not an active firewall" {
    # /etc/nftables.conf as Debian ships it, and the chains of Docker
    RULES='table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
	chain output {
		type filter hook output priority filter; policy accept;
	}
}
table ip filter {
	chain DOCKER {
		iifname != "docker0" oifname "docker0" counter packets 0 bytes 0 drop
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		jump DOCKER
	}
}
table inet f2b-table {
	chain f2b-chain {
		type filter hook input priority filter - 1; policy accept;
		tcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable
	}
}'
    _nft
    ! grep -q "nftables active" "$FINDINGS_FILE" || false
    grep -q "^FAIL	.*No active firewall detected" "$FINDINGS_FILE"
}

@test "network: nftables that drops by policy, by a rule or in a chain it jumps to is active" {
    RULES='table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established accept
	}
}'
    _nft; grep -q "^OK	.*nftables active (1 rules/chains)" "$FINDINGS_FILE"
    RULES='table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		tcp dport 22 accept comment "do not drop"
		meta l4proto vmap { tcp : jump tcp_in, udp : goto udp_in }
	}
	chain udp_in {
		jump last
	}
	chain last {
		counter packets 0 bytes 0 reject with icmpx admin-prohibited
	}
}'
    _nft; grep -q "^OK	.*nftables active" "$FINDINGS_FILE"
    RULES=${RULES/jump last/accept}; _nft
    ! grep -q "nftables active" "$FINDINGS_FILE" || false
}

@test "network: iptables that accepts everything is not a firewall, policy DROP is one" {
    RULES=""; _nft() { :; }
    command() { case "$2" in ufw|firewall-cmd|nft) return 1 ;; esac; builtin command "$@"; }
    findmnt() { :; }
    iptables() { printf 'Chain INPUT (policy ACCEPT)\ntarget prot opt source destination\n'; printf 'ACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0\n%.0s' 1 2 3 4; }
    run_network_check > /dev/null
    grep -q "^WARN	.*INPUT chain appears default-ACCEPT" "$FINDINGS_FILE"
    : > "$FINDINGS_FILE"
    iptables() { printf 'Chain INPUT (policy DROP)\ntarget prot opt source destination\nACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0\n'; }
    run_network_check > /dev/null
    grep -q "^OK	.*iptables INPUT has 1 rules" "$FINDINGS_FILE"
}

@test "network: without ss the open ports are not checked, and that is said" {
    ss() { return 127; }; findmnt() { :; }
    run_network_check > /dev/null
    grep -q "^WARN	.*Could not list the listening services: ss failed" "$FINDINGS_FILE"
    ! grep -q "Public listening ports: 0" "$FINDINGS_FILE" || false
}

@test "network: only loopback addresses are left out of the public listeners" {
    ss() { echo 'State Recv-Q Send-Q Local Peer'
           printf 'LISTEN 0 1 %s *:*\n' '127.0.0.53%lo:53' '[::1]:631' '[::ffff:127.0.0.1]:9300' '[2001:db8::1]:443' 192.0.127.5:80; }
    findmnt() { :; }
    run run_network_check
    grep -q "Public listening ports: 2" "$FINDINGS_FILE"
}
