#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# lib/remediate_ansible.sh — Generate an Ansible playbook from findings
#
# Needs lib/remediate.sh: what is held back as MANUAL and which files are
# copied aside first is decided there, for the script and the playbook alike.
#
# Text from the audited system reaches the playbook in three ways only:
#   names, messages  _ansible_clean, then _ansible_str (!unsafe '...')
#   commands         !unsafe block when plain ASCII, base64 when not
#   native modules   only values that match a strict pattern
# !unsafe tells Ansible never to evaluate {{ }} or {% %} in the value.

# _ansible_clean TEXT — set _CLEAN to TEXT with every byte YAML does not
# allow, and every invisible or text-reordering character, written as \xNN
_ansible_clean() {
    local LC_ALL=C s=$1 i=0 j n cp b len
    _CLEAN=""
    if [[ "$s" != *[!\ -~]* ]]; then _CLEAN=$s; return 0; fi
    len=${#s}
    while [ "$i" -lt "$len" ]; do
        printf -v b '%d' "'${s:i:1}"; b=$((b & 255))
        if   [ "$b" -ge 32 ]  && [ "$b" -le 126 ]; then n=1 cp=$b
        elif [ "$b" -ge 194 ] && [ "$b" -le 223 ]; then n=2 cp=$((b & 31))
        elif [ "$b" -ge 224 ] && [ "$b" -le 239 ]; then n=3 cp=$((b & 15))
        elif [ "$b" -ge 240 ] && [ "$b" -le 244 ]; then n=4 cp=$((b & 7))
        else n=0 cp=0; fi
        for ((j = 1; j < n; j++)); do
            printf -v b '%d' "'${s:i+j:1}"; b=$((b & 255))
            [ $((b & 192)) -eq 128 ] || { n=0; break; }
            cp=$(((cp << 6) | (b & 63)))
        done
        # Overlong forms, C1 controls, surrogates, noncharacters, line and
        # paragraph separators, zero-width and bidirectional controls, BOM
        if { [ "$n" -ge 2 ] && [ "$cp" -lt 160 ]; } \
          || { [ "$n" -eq 3 ] && [ "$cp" -lt 2048 ]; } \
          || { [ "$n" -eq 4 ] && { [ "$cp" -lt 65536 ] || [ "$cp" -gt 1114111 ]; }; } \
          || { [ "$cp" -ge 55296 ] && [ "$cp" -le 57343 ]; } \
          || [ $((cp & 65534)) -eq 65534 ] \
          || { [ "$cp" -ge 8203 ] && [ "$cp" -le 8207 ]; } \
          || { [ "$cp" -ge 8232 ] && [ "$cp" -le 8238 ]; } \
          || { [ "$cp" -ge 8288 ] && [ "$cp" -le 8303 ]; } \
          || [ "$cp" -eq 65279 ]; then
            n=0
        fi
        if [ "$n" -eq 0 ]; then
            printf -v b '%d' "'${s:i:1}"
            printf -v b '\\x%02x' $((b & 255))
            _CLEAN+=$b; n=1
        else
            _CLEAN+=${s:i:n}
        fi
        i=$((i + n))
    done
}

# _ansible_str TEXT — TEXT as a YAML string that Ansible does not evaluate
_ansible_str() {
    _ansible_clean "$1"
    printf "!unsafe '%s'" "${_CLEAN//\'/\'\'}"
}

# _ansible_tag TEXT — TEXT as a tag. Names with a meaning in Ansible or in
# this playbook get a prefix: a section called "never" must not skip its steps
_ansible_tag() {
    local t
    t=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | LC_ALL=C tr -cs 'a-z0-9' '-')
    t=${t#-}; t=${t%-}
    case "$t" in
        ''|all|always|never|tagged|untagged|manual|advice) t="section-$t" ;;
    esac
    printf '%s' "${t%-}"
}

# _ansible_native REMEDY NAME — print the native tasks for a remedy, or return 1.
# NAME is the finding as a YAML string from _ansible_str.
# Every part between "&&" must match one of the forms below exactly.
# Left to the shell on purpose:
#   chmod with an x bit   GNU chmod keeps setgid on a directory, "file" clears it
#   apt-get remove        asks first; the module would not
#   apt-get upgrade       the module also installs new packages
_ansible_native() {
    local cmd=${1%%  #*} part out="" key
    local sysctl_w='^sysctl -w ([a-z][a-z0-9_.]*)=([0-9]+)$'
    local sysctl_f="^echo '([a-z][a-z0-9_.]*)=([0-9]+)' >> (/etc/sysctl\.d/[A-Za-z0-9._-]+\.conf)\$"
    local chmod_re='^chmod (0?[0246]{3}|[ugo]-[rws]) (/[A-Za-z0-9._/@:+-]+)$'
    local unit_re='^systemctl enable --now ([A-Za-z0-9][A-Za-z0-9@._-]*)$'
    local apt_re='^apt-get install -y ([a-z0-9][a-z0-9.+-]*( [a-z0-9][a-z0-9.+-]*)*)$'
    cmd="${cmd%"${cmd##*[! ]}"}"
    while [ -n "$cmd" ]; do
        part=${cmd%% && *}
        if [ "$part" = "$cmd" ]; then cmd=""; else cmd=${cmd#* && }; [ -n "$cmd" ] || return 1; fi
        if [[ "$part" =~ $sysctl_w ]]; then
            printf -v part '%s\n' \
                "        - name: ${2%\'}: set ${BASH_REMATCH[1]} in the running kernel'" \
                "          ansible.builtin.shell: test \"\$(sysctl -n ${BASH_REMATCH[1]})\" = ${BASH_REMATCH[2]} || sysctl -w ${BASH_REMATCH[1]}=${BASH_REMATCH[2]}" \
                "          register: anzen_sysctl" \
                "          changed_when: anzen_sysctl.stdout | default('') | length > 0"
        elif [[ "$part" =~ $sysctl_f ]]; then
            key=${BASH_REMATCH[1]}
            printf -v part '%s\n' \
                "        - name: ${2%\'}: keep $key after a reboot'" \
                "          ansible.builtin.lineinfile:" \
                "            path: '${BASH_REMATCH[3]}'" \
                "            regexp: '^\\s*${key//./\\.}\\s*='" \
                "            line: '$key=${BASH_REMATCH[2]}'" \
                "            create: true"
        elif [[ "$part" =~ $chmod_re ]]; then
            printf -v part '%s\n' \
                "        - name: ${2%\'}: set the file mode'" \
                "          ansible.builtin.file:" \
                "            path: '${BASH_REMATCH[2]}'" \
                "            mode: '${BASH_REMATCH[1]}'"
        elif [[ "$part" =~ $unit_re ]]; then
            printf -v part '%s\n' \
                "        - name: ${2%\'}: enable and start the unit'" \
                "          ansible.builtin.systemd:" \
                "            name: '${BASH_REMATCH[1]}'" \
                "            enabled: true" \
                "            state: started"
        elif [[ "$part" =~ $apt_re ]]; then
            # latest: "apt-get install" also upgrades an installed package
            printf -v part '%s\n' \
                "        - name: ${2%\'}: install the package'" \
                "          ansible.builtin.apt:" \
                "            name: ['${BASH_REMATCH[1]// /"', '"}']" \
                "            state: latest"
        else
            return 1
        fi
        out+=$part
    done
    [ -n "$out" ] && printf '%s' "$out"
}

# _ansible_shell REMEDY NAME — the task that runs the original command with bash.
# Input is /dev/null: a command that asks a question must fail, not hang.
_ansible_shell() {
    printf '%s\n' \
        "        - name: $2" \
        "          ansible.builtin.shell:" \
        "            executable: /bin/bash" \
        "            cmd: !unsafe |"
    if [[ "$1" != *[!\ -~]* ]]; then
        # Newline before "}": the remedy may end in a "# comment"
        printf '              set -uo pipefail\n              { %s\n              } </dev/null\n' "$1"
    else
        # Bytes that YAML could change or refuse: shown for review, run from base64
        _ansible_clean "$1"
        printf '              # %s\n' "$_CLEAN"
        printf '              set -uo pipefail\n              { eval "$(printf %%s %s | base64 -d)"\n              } </dev/null\n' \
            "$(printf '%s' "$1" | base64 | tr -d '\n')"
    fi
}

# generate_ansible_playbook OUTPUT_FILE — write the playbook, print the number
# of findings in it (the same count as generate_remediate_script)
generate_ansible_playbook() {
    local output_file=$1
    local LC_ALL=C          # patterns and ranges by byte
    local count=0 cur_section="" reason f host title tag tasks
    host=$(_hostname)
    # The name goes into "hosts:", where * : , and "all" select more machines
    [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$host" != all && "$host" != ungrouped ]] || host=audited-host

    ( umask 077; {
        cat <<HEADER
---
# ============================================================
# Anzen remediation playbook
# Generated: $(date)
# Host:      $host
#
# REVIEW EVERY STEP BEFORE YOU RUN THIS. It changes the host as root.
#
#   Dry run:         ansible-playbook -i '$host,' -b --check --diff THIS_FILE
#   On this host:    ansible-playbook -i '$host,' -c local -b THIS_FILE
#   Over SSH:        ansible-playbook -i '$host,' -u admin -b THIS_FILE
#   One section:     add --tags SECTION, or a finding ID for one step
#
# - It is written for the audited host only, not for other machines.
# - The dry run covers only the native modules (file, apt, systemd,
#   lineinfile). A shell step does nothing under --check and shows "skipping".
#   A step that needs a package the dry run did not install can fail there.
# - Steps tagged "manual" are never run: they can lock you out or restart the
#   machine. They are printed, run them yourself, one at a time. Steps tagged
#   "advice" are notes.
# - A step that fails is reported and the rest still run; the play fails at
#   the end. A command that asks a question gets no answer and fails.
# - Some steps only look at something: use -v to see their output.
# - Needs only the modules that come with ansible-core.
# ============================================================
HEADER
        printf -- "- name: Anzen remediation\n  hosts: '%s'\n" "$host"
        cat <<'PLAY'
  gather_facts: false
  become: true
  environment:
    # No terminal here: keep changed config files instead of asking.
    # security-mac and downgrade are what dpkg allows by default
    DEBIAN_FRONTEND: noninteractive
    DPKG_FORCE: security-mac,downgrade,confdef,confold
  vars:
    anzen_failed: 0
    # Copy a file aside before the first step that edits it
    anzen_backup_script: |
      [ -f "$ANZEN_FILE" ] || exit 0
      [ -e "$ANZEN_BACKUP_DIR$ANZEN_FILE" ] && exit 0
      ( umask 077; mkdir -p "$ANZEN_BACKUP_DIR${ANZEN_FILE%/*}" ) && \
      cp -p "$ANZEN_FILE" "$ANZEN_BACKUP_DIR$ANZEN_FILE" && echo copied
    # A file sshd rejects must not stay on disk, or the next restart of sshd
    # leaves the host without SSH
    anzen_sshd_script: |
      command -v sshd >/dev/null 2>&1 || exit 0
      sshd -t 2>/dev/null && exit 0
      if [ -f "$ANZEN_BACKUP_DIR/etc/ssh/sshd_config" ]; then
        cp -p "$ANZEN_BACKUP_DIR/etc/ssh/sshd_config" /etc/ssh/sshd_config
        echo "sshd_config was not valid after the last change: backup restored" >&2
      else
        echo "sshd_config is not valid: fix it before sshd restarts" >&2
      fi
      exit 1
  tasks:
    - name: Choose the backup directory
      tags: [always]
      ansible.builtin.set_fact:
        anzen_backup_dir: "/var/backups/anzen-remediate-{{ '%Y%m%d-%H%M%S' | strftime }}"
PLAY

        while IFS=$'\t' read -r level sec msg id remedy; do
            [ -z "$remedy" ] && continue
            [ "$level" = "OK" ]   && continue
            [ "$level" = "INFO" ] && continue

            if [ "$sec" != "$cur_section" ]; then
                _ansible_clean "$sec"
                printf '\n    # ── %s ─────────────────────────────\n' "$_CLEAN"
                cur_section="$sec"
            fi

            title=$(_ansible_str "[$level] $msg ($id)")
            tag="$(_ansible_tag "$sec"), $(_ansible_tag "$id")"
            reason=""
            [[ "$remedy" == \#* ]] || reason=$(_remedy_manual_reason "$remedy")
            if [[ "$remedy" == \#* ]]; then
                printf '\n    - name: %s\n      tags: [%s, advice]\n      ansible.builtin.debug:\n        msg: %s\n' \
                    "$title" "$tag" "$(_ansible_str "$remedy")"
            elif [ -n "$reason" ]; then
                printf '\n    - name: %s\n      tags: [%s, manual]\n      ansible.builtin.debug:\n        msg:\n          - %s\n          - %s\n' \
                    "$title" "$tag" "$(_ansible_str "MANUAL: $reason. Not run by this playbook:")" "$(_ansible_str "$remedy")"
            else
                printf '\n    - name: %s\n      tags: [%s]\n      block:\n' "$title" "$tag"
                while IFS= read -r f; do
                    [ -n "$f" ] && printf '%s\n' \
                        "        - name: Copy $f aside" \
                        "          ansible.builtin.shell:" \
                        "            executable: /bin/bash" \
                        "            cmd: '{{ anzen_backup_script }}'" \
                        "          environment:" \
                        "            ANZEN_FILE: '$f'" \
                        "            ANZEN_BACKUP_DIR: '{{ anzen_backup_dir }}'" \
                        "          register: anzen_backup" \
                        "          changed_when: anzen_backup.stdout | default('') | length > 0"
                done < <(_remedy_edited_files "$remedy")
                tasks=$(_ansible_native "$remedy" "$title") || tasks=$(_ansible_shell "$remedy" "$title")
                printf '%s\n' "$tasks" \
                    "      rescue:" \
                    "        - name: Count the failed step" \
                    "          ansible.builtin.set_fact:" \
                    "            anzen_failed: '{{ anzen_failed | int + 1 }}'"
                [[ "${remedy%%  #*}" == *sshd_config* ]] && printf '%s\n' \
                    "      always:" \
                    "        - name: Put sshd_config back if sshd rejects it" \
                    "          ansible.builtin.shell:" \
                    "            executable: /bin/bash" \
                    "            cmd: '{{ anzen_sshd_script }}'" \
                    "          environment:" \
                    "            ANZEN_BACKUP_DIR: '{{ anzen_backup_dir }}'" \
                    "          changed_when: false" \
                    "          ignore_errors: true"
            fi
            count=$((count + 1))
        done < "$FINDINGS_FILE"

        cat <<'END'

    - name: Report failed steps
      tags: [always]
      ansible.builtin.fail:
        msg: "{{ anzen_failed }} step(s) failed, see above. Files as they were before: {{ anzen_backup_dir }}"
      when: anzen_failed | int > 0
END
        printf '\n# ── End of remediation (%s findings) ──\n' "$count"
    } > "$output_file" || exit 1
    # Same rule as remediate.sh: it lists what is wrong with the host
    chmod 600 "$output_file"
    echo "$count" )
}
