#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# checks/secrets.sh — Secrets and credential exposure

# _key_files — private-key files writable by group or accessible by others
# (group read is how Debian's ssl-cert group works). Permissions are filtered
# first — a host can hold 100k+ properly locked keys — then id_* and .p12
# count by name, .pem/.key only with a PRIVATE KEY block: certificates and
# chains share those extensions. Dependency trees and test fixtures are pruned
# so find does not walk them at all.
_key_files() {
    local -a skip=( \( -name node_modules -o -name vendor -o -name testdata -o -name fixtures
                     -o -name site-packages -o -name .cache -o -path "*/go/pkg/mod"
                     -o -path "*/containers/storage/overlay" -o -path "*/docker/overlay2"
                     -o -path "*/ca-trust" -o -path "*/ca-certificates" \) -prune -o )
    local roots=(/home /root "${ANZEN_ETC:-/etc}" /opt /srv)
    # One walk: by-name matches print directly, .pem/.key go to batched grep
    # No brackets around -exec ... {} +: the find of BusyBox then never runs it
    find -H "${roots[@]}" -xdev "${skip[@]}" -type f -perm /027 \
        \( -name "id_rsa" -o -name "id_ecdsa" -o -name "id_ed25519" -o -name "*.p12" \) -print \
        -o -type f -perm /027 \( -name "*.pem" -o -name "*.key" -o -name "ssh_host_*_key" \) \
        -exec grep -lE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' {} + 2>/dev/null
}

run_secrets_check() {
    section "Secrets & Credentials"
    local key_files; key_files=$(_key_files)

    # Private key files with loose permissions
    local loose_keys=0
    while IFS= read -r f; do
        f_resource file "$f"
        f_evidence_redacted file "$f"
        fail "Private key with loose permissions: $f ($(stat -c "%a" "$f" 2>/dev/null))"
        remedy "chmod 600 $(_q "$f")"
        loose_keys=$((loose_keys+1))
    done < <(head -30 <<< "$key_files" | grep .)
    [ "$loose_keys" -lt 30 ] || f_cut secrets.keys.permissions
    [ "$loose_keys" -eq 0 ] && ok "No private keys with loose permissions found"

    # World-readable private keys
    local world_keys
    world_keys=$(while IFS= read -r f; do
        [ -n "$f" ] && [ $((8#$(stat -c %a "$f") & 8#004)) -ne 0 ] && echo "$f"
    done <<< "$key_files" | head -10)
    [ "$(grep -c . <<< "$world_keys")" -lt 10 ] || f_cut secrets.keys.permissions
    if [ -n "$world_keys" ]; then
        while IFS= read -r f; do
            f_resource file "$f"
            f_evidence_redacted file "$f"
            fail "World-readable private key: $f"
            remedy "chmod 600 $(_q "$f")"
        done <<< "$world_keys"
    fi

    # .env files readable by current user
    local env_count=0
    while IFS= read -r f; do
        f_resource file "$f"
        f_evidence_redacted file "$f"
        warn ".env file found: $f"
        env_count=$((env_count+1))
        [ "$env_count" -ge 5 ] && break
    done < <(find /home /root /opt /srv /var/www /etc -xdev -name ".env" -type f 2>/dev/null | head -10)
    [ "$env_count" -lt 5 ] || f_cut secrets.files.env
    [ "$env_count" -eq 0 ] && ok "No .env files found in common locations"

    # AWS credentials
    for f in /root/.aws/credentials /home/*/.aws/credentials; do
        [ -f "$f" ] || continue
        PERM=$(stat -c "%a" "$f" 2>/dev/null)
        if [ $((8#${PERM:-0} & 8#077)) -ne 0 ]; then
            f_resource file "$f"
            f_evidence_redacted file "$f"
            fail "AWS credentials file loose permissions: $f ($PERM)"
            remedy "chmod 600 $(_q "$f")"
        else
            f_resource file "$f"
            f_evidence_redacted file "$f"
            ok "AWS credentials protected: $f"
        fi
    done

    # .netrc files
    for f in /root/.netrc /home/*/.netrc; do
        [ -f "$f" ] || continue
        f_resource file "$f"
        f_evidence_redacted file "$f"
        warn ".netrc file found (may contain plaintext credentials): $f"
        remedy "# read $(_q "$f") first: curl, ftp and git log in with it. Move the login to a credential helper, copy the file aside, then remove it"
    done

    # Hardcoded secrets in config files
    # One quick search over all files first: the slow tests below read only files
    # with such a word. The old limit of 50 files was used up by /etc alone
    local secret_count=0 conf_files cut=false
    local conf_cap=${ANZEN_CONF_CAP:-5000}   # for tests
    conf_files=$(find ${ANZEN_CONF_DIRS:-/etc /opt /srv /var/www} -xdev -type f \
        \( -name "*.conf" -o -name "*.cfg" -o -name "*.ini" -o -name "*.yml" -o -name "*.yaml" -o -name "*.env" \) \
        ! -path "*/\.*" 2>/dev/null | head -n "$conf_cap")
    [ "$(grep -c . <<< "$conf_files")" -lt "$conf_cap" ] || cut=true
    # \s has no meaning inside brackets: [^\s] was "no backslash and no s"
    local secret_patterns='(password|secret|api_key|token)\s*=\s*[^$[:space:]][^[:space:]]{3,}|AWS_SECRET'
    # YAML: only a key at the start of a line, without variables, tags and sops values
    local yaml_pattern='^[[:space:]-]*["'\'']?[a-z0-9_.-]*(password|secret|api_key|token)["'\'']?[[:space:]]*:[[:space:]]+["'\'']?[^][:space:]"'\''$!{<>|&*#[][^[:space:]]{3,}[[:space:]]*(#.*)?$'
    local yaml_plain=':[[:space:]]+["'\'']?((true|false|null|none)["'\'']?[[:space:]]*(#.*)?$|ENC\[|/|[^[:space:]]*password["'\'']?$)'
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        # Skip binary files
        if command -v file &>/dev/null; then
            file "$f" 2>/dev/null | grep -q "text" || continue
        else
            # Minimal images have no "file": every file was skipped, and the
            # result was OK. grep -I takes binary files as no match
            grep -qI . "$f" 2>/dev/null || continue
        fi
        if grep -qEi "$secret_patterns" "$f" 2>/dev/null \
            || { [[ $f == *.y*ml ]] && grep -qviE "$yaml_plain" < <(grep -Ei "$yaml_pattern" "$f" 2>/dev/null); }; then
            f_resource file "$f"
            f_evidence_redacted file "$f"
            warn "Possible hardcoded secret in: $f"
            secret_count=$((secret_count+1))
            [ "$secret_count" -ge 5 ] && { cut=true; break; }
        fi
    done < <([ -z "$conf_files" ] || tr '\n' '\0' <<< "$conf_files" | xargs -0 grep -liE 'password|secret|api_key|token' 2>/dev/null)
    ! $cut || f_cut secrets.files.hardcoded
    if [ "$secret_count" -eq 0 ]; then
        if $cut; then info "Secrets searched only in the first $conf_cap files with settings"
        else ok "No obvious hardcoded secrets in config files"; fi
    fi

    # SSH agent socket
    if [ -n "${SSH_AUTH_SOCK:-}" ] && [ -S "${SSH_AUTH_SOCK:-}" ]; then
        SOCK_PERM=$(stat -c "%a %U" "$SSH_AUTH_SOCK" 2>/dev/null)
        info "SSH agent socket: $SSH_AUTH_SOCK ($SOCK_PERM)"
    fi
}
