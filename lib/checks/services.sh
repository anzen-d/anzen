#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/services.sh — Containers, databases, brute-force protection, SMB

# _svc_where PORT — the addresses PORT listens on, as evidence
_svc_where() { echo "tcp/$1 on $(_svc_listen_addrs "$1" | tr '\n' ' ')"; }

run_services_check() {
    section "Docker & Containers"

    local _u; _u=$(_invoking_user)
    if grep -qw docker < <(groups "$_u" 2>/dev/null); then
        f_resource user "$_u"
        f_evidence command "groups $_u" "docker"
        fail "User '$_u' is in 'docker' group — equivalent to passwordless root"
        remedy "gpasswd -d $(_q "$_u") docker  # requires logout to take effect; after that this user needs sudo for docker"
    fi
    if grep -qw microk8s < <(groups "$_u" 2>/dev/null); then
        f_resource user "$_u"
        f_evidence command "groups $_u" "microk8s"
        warn "User '$_u' is in 'microk8s' group — verify cluster RBAC"
    fi

    if command -v docker &>/dev/null; then
        local ps_ok=true ids
        ids=$(docker ps -q 2>/dev/null) || ps_ok=false
        RUNNING=$(grep -c . <<< "$ids")
        info "Running containers: $RUNNING"

        PRIV=$(docker ps --quiet 2>/dev/null \
            | xargs -I{} docker inspect {} \
                --format '{{.Name}} privileged={{.HostConfig.Privileged}}' 2>/dev/null \
            | grep "privileged=true" || true)
        if [ -n "$PRIV" ]; then
            f_evidence command "docker inspect" "$(tr '\n' ' ' <<< "$PRIV")"
            fail "Privileged container(s): $PRIV"
            remedy "# Edit docker-compose.yml or run flags to remove privileged: true"
        elif ! $ps_ok && [ -S /var/run/docker.sock ]; then
            # Without a socket the daemon is off and no container runs
            f_status error
            f_evidence command "docker ps" "exit status not 0"
            warn "Could not check for privileged containers: docker ps failed"
        else
            ok "No privileged containers"
        fi

        HOST_NET=$(docker ps --quiet 2>/dev/null \
            | xargs -I{} docker inspect {} \
                --format '{{.Name}} network={{.HostConfig.NetworkMode}}' 2>/dev/null \
            | grep "network=host" || true)
        if [ -n "$HOST_NET" ]; then
            f_evidence command "docker inspect" "$(tr '\n' ' ' <<< "$HOST_NET")"
            warn "Container(s) using host network: $HOST_NET"
        fi

        if [ -S /var/run/docker.sock ]; then
            SOCK_PERM=$(stat -c "%a %U:%G" /var/run/docker.sock 2>/dev/null)
            info "Docker socket: $SOCK_PERM"
        fi
    fi

    section "Intrusion Prevention"

    IPS_FOUND=false

    if command -v fail2ban-client &>/dev/null; then
        STATUS=$(_svc_state fail2ban || true)
        if [ "$STATUS" = "active" ]; then
            f_resource service fail2ban
            f_evidence command "systemctl is-active fail2ban" "$STATUS"
            ok "fail2ban is active (native)"
            JAILS=$(_priv fail2ban-client status 2>/dev/null | grep "Jail list" | cut -d: -f2 | xargs)
            [ -n "$JAILS" ] && info "fail2ban jails: $JAILS"
            IPS_FOUND=true
        else
            f_resource service fail2ban
            f_evidence command "systemctl is-active fail2ban" "$STATUS"
            warn "fail2ban installed but not running"
            remedy "systemctl enable --now fail2ban"
        fi
    fi

    if ! $IPS_FOUND && command -v docker &>/dev/null; then
        if grep -qi "fail2ban" < <(docker ps 2>/dev/null); then
            ok "fail2ban running in Docker"; IPS_FOUND=true
        fi
    fi

    if command -v cscli &>/dev/null; then
        STATUS=$(_svc_state crowdsec || true)
        if [ "$STATUS" = "active" ]; then
            f_resource service crowdsec
            f_evidence command "systemctl is-active crowdsec" "$STATUS"
            ok "CrowdSec is active (native)"; IPS_FOUND=true
        else
            f_resource service crowdsec
            f_evidence command "systemctl is-active crowdsec" "$STATUS"
            warn "CrowdSec installed but not running"
            remedy "systemctl enable --now crowdsec"
        fi
    fi

    if ! $IPS_FOUND && command -v docker &>/dev/null; then
        if grep -qi "crowdsec" < <(docker ps 2>/dev/null); then
            ok "CrowdSec running in Docker"; IPS_FOUND=true
        fi
    fi

    if ! $IPS_FOUND; then
        fail "No intrusion prevention system (fail2ban or CrowdSec)"
        remedy "$(_pkg_install fail2ban fail2ban "systemctl enable --now fail2ban")  # on RHEL and its rebuilds the package is in EPEL"
    fi

    section "Database Exposure"

    if grep -q ":5432[[:space:]]" < <(ss -tlnp 2>/dev/null); then
        if _svc_public_tcp 5432; then
            f_resource port "5432/tcp"
            f_evidence command "ss -tln" "$(_svc_where 5432)"
            warn "PostgreSQL listening on 0.0.0.0:5432"
            remedy "# set listen_addresses = 'localhost' in postgresql.conf, then: systemctl restart postgresql. Clients on other machines lose access: check with ss -tn 'sport = :5432' first"
        else
            f_resource service "postgresql:5432"
            f_evidence command "ss -tln" "$(_svc_where 5432)"
            ok "PostgreSQL bound to localhost"
        fi
        # One file per cluster, all of them count: the one with trust is shown
        local _hba _trust='^[^#]*[[:space:]]trust[[:space:]]*(#.*)?$'
        PG_HBA=""
        while IFS= read -r _hba; do
            [ -n "$PG_HBA" ] || PG_HBA=$_hba
            [ -r "$_hba" ] || { PG_HBA=$_hba; continue; }
            if grep -qE "$_trust" "$_hba"; then PG_HBA=$_hba; break; fi
        done < <(find ${ANZEN_PG_DIRS:-/etc/postgresql /var/lib/postgresql /var/lib/pgsql} -name pg_hba.conf 2>/dev/null)
        if [ -n "$PG_HBA" ]; then
            if [ ! -r "$PG_HBA" ]; then
                f_resource service "postgresql:5432"
                f_status error
                f_evidence file "$PG_HBA" "not readable"
                warn "Could not read pg_hba.conf — authentication not checked"
            elif grep -qE "$_trust" "$PG_HBA" 2>/dev/null; then
                f_resource service "postgresql:5432"
                f_evidence file "$PG_HBA" "$(grep -E "$_trust" "$PG_HBA" | head -3 | tr -s '\n\t ' ' ')"
                fail "pg_hba.conf: 'trust' auth — passwordless DB access"
                remedy "# Give every role that logs in a password first (\\password ROLE in psql, with password_encryption = scram-sha-256), or it is refused. Then copy $PG_HBA, replace 'trust' with 'scram-sha-256', run SELECT pg_reload_conf(); and check that no line of pg_hba_file_rules has an error. Keep a session open until a new login works"
            else
                f_resource service "postgresql:5432"
                f_evidence file "$PG_HBA" "no line with the method trust"
                ok "pg_hba.conf: no 'trust' auth"
            fi
        fi
    fi

    if _svc_public_tcp 6379; then
        f_resource port "6379/tcp"
        f_evidence command "ss -tln" "$(_svc_where 6379)"
        fail "Redis (6379) exposed on public interface"
        remedy "# Clients on other machines lose access, and a Redis that does not save to disk loses its data at a restart: run redis-cli BGSAVE first. Then set bind 127.0.0.1 -::1 in redis.conf and restart Redis"
    fi
    # Redis without requirepass answers PING with +PONG; with a password, -NOAUTH
    local _ra
    _ra=$(_svc_probe_addr 6379)
    if [ -n "$_ra" ] && _svc_probe "$_ra" 6379 'PING\r\n' | grep -q '^+PONG'; then
        if _svc_public_tcp 6379; then
            f_resource service "redis:6379"
            f_evidence network "$_ra:6379" "PING answered with +PONG"
            fail "Redis on $_ra:6379 accepts commands without a password"
        else
            f_resource service "redis:6379"
            f_evidence network "$_ra:6379" "PING answered with +PONG"
            warn "Redis on $_ra:6379 accepts commands without a password (local only)"
        fi
        remedy "# set requirepass (or an ACL user) in redis.conf, then: systemctl restart redis"
    fi

    # ZooKeeper has no client authentication by default (ACL world:anyone);
    # the srvr four-letter command answers on any reachable port
    _ra=$(_svc_probe_addr 2181)
    if [ -n "$_ra" ] && _svc_probe "$_ra" 2181 'srvr' | grep -q '^Zookeeper version'; then
        if _svc_public_tcp 2181; then
            f_resource service "zookeeper:2181"
            f_evidence network "$_ra:2181" "srvr answered with the version"
            fail "ZooKeeper on $_ra:2181 answers without authentication"
        else
            f_resource service "zookeeper:2181"
            f_evidence network "$_ra:2181" "srvr answered with the version"
            warn "ZooKeeper on $_ra:2181 answers without authentication (local only)"
        fi
        remedy "# bind clientPortAddress=127.0.0.1 in zoo.cfg, or enable SASL/mTLS client auth and set ACLs on znodes"
    fi

    # Kafka: a Metadata v0 request answered on a plain listener means any
    # client can list, read and write topics (SASL listeners drop it unanswered)
    _ra=$(_svc_probe_addr 9092)
    if [ -n "$_ra" ] && _svc_probe "$_ra" 9092 '\x00\x00\x00\x0e\x00\x03\x00\x00\x00\x00\x00\x01\xff\xff\x00\x00\x00\x00' \
            | od -An -tx1 | tr -d ' \n' | grep -qE '^[0-9a-f]{8}00000001'; then
        if _svc_public_tcp 9092; then
            f_resource service "kafka:9092"
            f_evidence network "$_ra:9092" "Metadata request answered"
            fail "Kafka on $_ra:9092 answers without authentication"
        else
            f_resource service "kafka:9092"
            f_evidence network "$_ra:9092" "Metadata request answered"
            warn "Kafka on $_ra:9092 answers without authentication (local only)"
        fi
        remedy "# use SASL_SSL (or SSL with client certificates) listeners in server.properties and set ACLs (allow.everyone.if.no.acl.found=false)"
    fi

    # Elasticsearch, CouchDB, etcd and Solr answering over plain HTTP without
    # credentials (or RabbitMQ with its default guest login): anyone who
    # reaches the port reads (and usually writes) all data
    local _spec _port _name _path _body _match _auth _a _r _what
    for _spec in "9200|Elasticsearch|/||\"cluster_name\"" \
                 "5984|CouchDB|/_all_dbs||^\\[" \
                 "2379|etcd|/v3/kv/range|{\"key\":\"AA==\",\"limit\":1}|\"header\"" \
                 "8983|Solr|/solr/admin/info/system?wt=json||\"solr_home\"" \
                 "15672|RabbitMQ|/api/whoami||\"name\":\"guest\"|guest:guest"; do
        IFS='|' read -r _port _name _path _body _match _auth <<< "$_spec"
        _a=$(_svc_probe_addr "$_port")
        [ -n "$_a" ] || continue
        _r=$(_svc_http "$_a" "$_port" "$_path" "$_body" "$_auth") || continue
        [ "${_r%%	*}" = 200 ] && grep -qE "$_match" <<< "${_r#*	}" || continue
        _what="answers without authentication"
        [ -n "$_auth" ] && _what="accepts the default ${_auth%%:*} login"
        if _svc_public_tcp "$_port"; then
            f_resource service "${_name,,}:$_port"
            f_evidence network "http://$_a:$_port$_path" "HTTP 200, $_what"
            fail "$_name on $_a:$_port $_what"
        else
            f_resource service "${_name,,}:$_port"
            f_evidence network "http://$_a:$_port$_path" "HTTP 200, $_what"
            warn "$_name on $_a:$_port $_what (local only)"
        fi
        case $_name in
            Elasticsearch) remedy "# enable security: xpack.security.enabled: true in elasticsearch.yml, then set passwords (elasticsearch-reset-password)" ;;
            CouchDB)       remedy "# create an admin in local.ini [admins] and set [chttpd] require_valid_user = true, then restart couchdb" ;;
            Solr)          remedy "# enable the BasicAuthPlugin in security.json (bin/solr auth enable), bind SOLR_JETTY_HOST=127.0.0.1 unless remote clients need it" ;;
            RabbitMQ)      remedy "# create your own admin first: rabbitmqctl add_user NAME, rabbitmqctl set_user_tags NAME administrator, rabbitmqctl set_permissions -p / NAME '.*' '.*' '.*'. Move the programs that log in as guest, then: rabbitmqctl delete_user guest" ;;
            etcd)          remedy "# enable client TLS auth (--client-cert-auth, --trusted-ca-file) or etcdctl auth enable; bind --listen-client-urls to localhost" ;;
        esac
    done

    # Memcached has no authentication by default, and UDP 11211 is a
    # well-known DDoS amplification vector
    if _svc_public_tcp 11211; then
        f_resource port "11211/tcp"
        f_evidence command "ss -tln" "$(_svc_where 11211)"
        fail "Memcached (11211) exposed on public interface"
        remedy "# set -l 127.0.0.1 in /etc/memcached.conf (OPTIONS= in /etc/sysconfig/memcached), then: systemctl restart memcached"
    fi
    if ss -ulnp 2>/dev/null | awk 'NR>1{print $4}' | grep -E ':11211$' | grep -qvE '^(127\.|\[::1\]|::1)'; then
        f_resource port "11211/udp"
        f_evidence command "ss -uln" "udp/11211 on a public address"
        fail "Memcached UDP (11211) listening on public interface — DDoS amplification risk"
        remedy "# add -U 0 to the memcached options to disable UDP, then: systemctl restart memcached"
    fi

    # MongoDB: exposed instances without auth are mass-scanned and ransomed
    if _svc_public_tcp 27017; then
        local _mauth=""
        for _mc in /etc/mongod.conf /etc/mongodb.conf; do
            [ -f "$_mc" ] && _mauth=$(grep -E '^\s*authorization:\s*enabled' "$_mc" 2>/dev/null)
            [ -n "$_mauth" ] && break
        done
        if [ -n "$_mauth" ]; then
            f_resource port "27017/tcp"
            f_evidence command "ss -tln" "$(_svc_where 27017)"
            warn "MongoDB (27017) exposed on public interface (authorization enabled)"
        else
            f_resource port "27017/tcp"
            f_evidence command "ss -tln" "$(_svc_where 27017)"
            fail "MongoDB (27017) exposed on public interface — authorization not confirmed"
        fi
        remedy "# First create an administrator in the admin database and a user for each program (mongosh, db.createUser), and give the programs their login: without one they are refused. Then in mongod.conf: net.bindIp: 127.0.0.1 and security.authorization: enabled, and systemctl restart mongod. Clients on other machines lose access"
    fi

    if _svc_public_tcp 3306; then
        f_resource port "3306/tcp"
        f_evidence command "ss -tln" "$(_svc_where 3306)"
        warn "MySQL/MariaDB (3306) exposed on public interface"
        remedy "# set bind-address = 127.0.0.1 in my.cnf, then: systemctl restart mysql. Clients on other machines lose access: check with ss -tn 'sport = :3306' first"
    fi

    section "Samba / SMB"

    if grep -qE ":(139|445)[[:space:]]" < <(ss -tlnp 2>/dev/null); then
        local smb_port=445
        [ -n "$(_svc_listen_addrs 445)" ] || smb_port=139
        f_resource service "smb:$smb_port"
        f_evidence command "ss -tln" "$(_svc_where "$smb_port")"
        warn "Samba (SMB) is listening — verify shares are locked down"
        if command -v testparm &>/dev/null; then
            local shares shares_ok=true
            shares=$(_priv testparm -s 2>/dev/null) || shares_ok=false
            # A path or a share name with "public" in it gives no access to guests
            GUEST=""
            if grep -qiE '^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)' <<< "$shares"; then
                GUEST=$(echo "$shares" | grep -iE "guest ok|public" | grep -iv "no" | head -5 || true)
            fi
            if [ -n "$GUEST" ]; then
                f_resource service "smb:$smb_port"
                f_evidence command "testparm -s" "$(tr -s '\n\t ' ' ' <<< "$GUEST")"
                fail "Samba guest/public share may be enabled: $GUEST"
                remedy "# in smb.conf [global]: map to guest = never; and guest ok = no in each share"
            elif ! $shares_ok; then
                f_resource service "smb:$smb_port"
                f_status error
                f_evidence command "testparm -s" "exit status not 0"
                warn "Could not read the Samba configuration: testparm failed"
            else
                f_resource service "smb:$smb_port"
                f_evidence command "testparm -s" "no guest ok or public share"
                ok "No obvious guest shares in Samba config"
            fi
        fi
    fi
}
