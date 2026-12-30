#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/tls.sh — TLS certificate expiry and configuration checks

# _tls_weak_cert LABEL — read one PEM certificate on stdin; report an RSA key
# shorter than 2048 bits (FAIL) or a SHA-1/MD5 signature (WARN). Self-signed
# certificates are not checked for SHA-1: nothing verifies their signature
_tls_weak_cert() {
    local label=$1 text bits sig subj iss
    text=$(openssl x509 -noout -text -subject -issuer -nameopt RFC2253 2>/dev/null) || return 0
    if grep -q "Public Key Algorithm: rsaEncryption" <<< "$text"; then
        bits=$(echo "$text" | grep -oE "Public-Key: \(([0-9]+) bit\)" | grep -oE "[0-9]+" | head -1)
        if [ -n "$bits" ] && [ "$bits" -lt 2048 ]; then
            f_resource certificate "$label"
            f_evidence command "openssl x509 -text" "Public-Key: ($bits bit)"
            fail "TLS certificate with a ${bits}-bit RSA key: $label"
            remedy "# reissue $label with an RSA 2048+ or ECDSA P-256 key"
        fi
    fi
    sig=$(echo "$text" | grep -m1 "Signature Algorithm:" | awk '{print $3}')
    subj=$(echo "$text" | sed -n 's/^subject=//p')
    iss=$(echo "$text" | sed -n 's/^issuer=//p')
    if [ "$subj" != "$iss" ] && grep -qiE "^(sha1|md5)" <<< "$sig"; then
        f_resource certificate "$label"
        f_evidence command "openssl x509 -text" "Signature Algorithm: $sig"
        warn "TLS certificate signed with $sig: $label"
        remedy "# reissue $label: SHA-1 signatures are rejected by current clients"
    fi
    # Browsers and most TLS clients ignore the CN: a CA-issued server
    # certificate without a SAN fails name checks. CA certificates have none
    if [ "$subj" != "$iss" ] && ! grep -q "CA:TRUE" <<< "$text" && \
       ! grep -q "X509v3 Subject Alternative Name" <<< "$text"; then
        f_resource certificate "$label"
        f_evidence command "openssl x509 -text" "subject=$subj, no X509v3 Subject Alternative Name"
        warn "TLS certificate without a Subject Alternative Name: $label"
        remedy "# reissue $label with the host names in subjectAltName (clients ignore the CN)"
    fi
}

# _cert_epoch DATE — seconds of a date as openssl prints it ("Dec  5 22:20:07 2026
# GMT"), which the date of BusyBox reads only with its format
_cert_epoch() {
    date -d "$1" +%s 2>/dev/null || date -u -D '%b %d %H:%M:%S %Y' -d "$1" +%s 2>/dev/null
}

# _tls_client PORT ARGS... — s_client to the address PORT listens on. With a time
# limit: a port that accepts and says nothing would hold the audit for ever
_tls_client() {
    local port=$1 addr; shift
    addr=$(_svc_probe_addr "$port")
    case $addr in *:*) addr="[$addr]" ;; esac
    echo Q | timeout 10 openssl s_client -connect "${addr:-127.0.0.1}:$port" "$@"
}

run_tls_check() {
    section "TLS Certificates"

    if ! command -v openssl &>/dev/null; then
        info "openssl not available — skipping TLS checks"
        return
    fi

    local warn_days="${TLS_WARN_DAYS:-30}"
    local fail_days="${TLS_FAIL_DAYS:-7}"

    # Check listening HTTPS ports
    local https_ports
    https_ports=$(ss -tlnp 2>/dev/null | awk 'NR>1{print $4}' \
        | grep -oE ':[0-9]+$' | tr -d ':' \
        | sort -un \
        | grep -E '^(443|8443|4443|8080|9443)$' || true)

    # Also check common local cert files
    local cert_files=()
    while IFS= read -r f; do
        cert_files+=("$f")
    # certbot keeps every old certificate in archive/ and links live/ to the
    # current one: only that one counts
    done < <({ for f in /etc/letsencrypt/live/*/cert.pem; do [ -e "$f" ] && readlink -f "$f"; done
        find /etc/ssl /etc/nginx /etc/apache2 /etc/letsencrypt /opt \
        -path /etc/letsencrypt/archive -prune -o -type f \( -name "*.crt" -o -name "*.pem" -o -name "fullchain.pem" \) \
        ! -name "*ca*" ! -name "*chain*" -print \
        2>/dev/null; } | head -20)
    [ "${#cert_files[@]}" -lt 20 ] || f_cut tls.certificate.expiry tls.certificate.weak_key tls.certificate.weak_signature tls.certificate.missing_san

    local checked=0

    # Check cert files directly
    for cert in "${cert_files[@]}"; do
        # Skip if not a certificate (e.g., private key PEMs)
        openssl x509 -in "$cert" -noout 2>/dev/null || continue
        local expiry
        expiry=$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | cut -d= -f2-)
        [ -z "$expiry" ] && continue
        local expiry_epoch
        expiry_epoch=$(_cert_epoch "$expiry") || continue
        local now_epoch
        now_epoch=$(date +%s)
        local days_left=$(( (expiry_epoch - now_epoch) / 86400 ))
        local subject
        subject=$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | sed 's/subject=//')
        _tls_weak_cert "$cert" < "$cert"

        if [ "$days_left" -le 0 ]; then
            f_resource certificate "$cert"
            f_evidence command "openssl x509 -enddate" "notAfter=$expiry"
            fail "Certificate EXPIRED: $cert ($subject)"
            remedy "certbot renew  # or replace cert at $cert"
        elif [ "$days_left" -le "$fail_days" ]; then
            f_resource certificate "$cert"
            f_evidence command "openssl x509 -enddate" "notAfter=$expiry"
            fail "Certificate expires in ${days_left}d: $cert ($subject)"
            remedy "certbot renew  # expires in ${days_left} days: $cert"
        elif [ "$days_left" -le "$warn_days" ]; then
            f_resource certificate "$cert"
            f_evidence command "openssl x509 -enddate" "notAfter=$expiry"
            warn "Certificate expires in ${days_left}d: $cert ($subject)"
            remedy "certbot renew  # expires in ${days_left} days: $cert"
        else
            f_resource certificate "$cert"
            f_evidence command "openssl x509 -enddate" "notAfter=$expiry"
            ok "Certificate valid ${days_left}d: $(basename "$cert")"
        fi
        checked=$((checked+1))
    done

    # Check live HTTPS ports on localhost
    local tls_ports=""
    for port in $https_ports; do
        local expiry pem
        pem=$(_tls_client "$port" -servername localhost 2>/dev/null | openssl x509 2>/dev/null) || continue
        expiry=$(echo "$pem" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2-)
        [ -z "$expiry" ] && continue
        echo "$pem" | _tls_weak_cert "port $port"
        tls_ports+=" $port"
        local expiry_epoch
        expiry_epoch=$(_cert_epoch "$expiry") || continue
        local now_epoch
        now_epoch=$(date +%s)
        local days_left=$(( (expiry_epoch - now_epoch) / 86400 ))

        if [ "$days_left" -le 0 ]; then
            f_resource service "$port/tcp"
            f_evidence network "127.0.0.1:$port" "notAfter=$expiry"
            fail "TLS cert EXPIRED on port $port"
            remedy "certbot renew  # port $port cert expired"
        elif [ "$days_left" -le "$fail_days" ]; then
            f_resource service "$port/tcp"
            f_evidence network "127.0.0.1:$port" "notAfter=$expiry"
            fail "TLS cert on port $port expires in ${days_left}d"
            remedy "certbot renew  # port $port cert expires in ${days_left} days"
        elif [ "$days_left" -le "$warn_days" ]; then
            f_resource service "$port/tcp"
            f_evidence network "127.0.0.1:$port" "notAfter=$expiry"
            warn "TLS cert on port $port expires in ${days_left}d"
            remedy "certbot renew"
        else
            f_resource service "$port/tcp"
            f_evidence network "127.0.0.1:$port" "notAfter=$expiry"
            ok "TLS cert on port $port valid ${days_left}d"
        fi
        checked=$((checked+1))
    done

    # Weak protocols, only on ports that served a certificate above
    for port in $tls_ports; do
        local tls1_ok
        # OpenSSL 3 offers TLS 1.0 only at security level 0
        tls1_ok=$(_tls_client "$port" -tls1 -cipher 'DEFAULT@SECLEVEL=0' 2>&1 | grep "Cipher is" | grep -vc "(NONE)" || true)
        if [ "${tls1_ok:-0}" -gt 0 ]; then
            f_resource service "$port/tcp"
            f_evidence network "127.0.0.1:$port" "handshake with TLS 1.0 completed"
            fail "TLSv1.0 accepted on port $port (deprecated)"
            remedy "# Disable TLSv1.0/1.1 in your server config (nginx: ssl_protocols TLSv1.2 TLSv1.3)"
        fi
    done

    [ "$checked" -eq 0 ] && info "No TLS certificates found to check"
}
