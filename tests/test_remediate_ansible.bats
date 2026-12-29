#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_remediate_ansible.bats — Tests for lib/remediate_ansible.sh
#
# Tests that run a generated playbook change the machine: they need
# ANZEN_TEST_ANSIBLE=1 (set it in a throwaway container only), root and
# ansible-playbook, and skip otherwise.

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    FINDINGS_FILE="$(mktemp)"
    NO_COLOR=true QUIET=true
    export ANZEN_DIR FINDINGS_FILE NO_COLOR QUIET
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/output.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/remediate.sh"
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/remediate_ansible.sh"
    _hostname() { echo web-01; }
    PB="$BATS_TEST_TMPDIR/play.yml"
}

teardown() {
    rm -f "$FINDINGS_FILE" "${FINDINGS_FILE}.tmp" "${FINDINGS_FILE}.meta"
}

need_yaml() { python3 -c 'import yaml' 2>/dev/null || skip "python3-yaml not installed"; }

need_ansible() {
    [ "${ANZEN_TEST_ANSIBLE:-}" = 1 ] || skip "set ANZEN_TEST_ANSIBLE=1 in a throwaway container"
    [ "$(id -u)" -eq 0 ] || skip "needs root"
    command -v ansible-playbook >/dev/null || skip "ansible-playbook not installed"
}

play() { ANSIBLE_NOCOLOR=1 ansible-playbook -i 'web-01,' -c local "$@" "$PB"; }

# q PYTHON — run PYTHON with the parsed tasks in "tasks". !unsafe values
# become class U, so a value Ansible would evaluate is told apart.
q() {
    python3 - "$PB" "$1" <<'PY'
import sys, yaml
class U(str): pass
class L(yaml.SafeLoader): pass
L.add_constructor('!unsafe', lambda l, n: U(l.construct_scalar(n)))
play = yaml.load(open(sys.argv[1], encoding='utf-8'), L)[0]
tasks = play['tasks']
steps = [t for t in tasks if t['tags'] != ['always']]
def cmds():
    for t in steps:
        for s in t.get('block', []):
            yield s
exec(sys.argv[2])
PY
}

# Every remedy in the checks, variables left as text
all_remedies() {
    grep -rhoE 'remedy "[^"$]+"' "$ANZEN_DIR"/lib/checks "$ANZEN_DIR"/plugins \
        | sed -e 's/^remedy "//' -e 's/"$//'
}

manual_remedies() {
    cat <<'EOF'
reboot
sed -i 's/SELINUX=disabled/SELINUX=enforcing/' /etc/selinux/config && reboot
ufw allow 22/tcp && ufw enable  # the allow rule keeps SSH reachable
systemctl enable --now firewalld
kill 4242  # then find the cron job
sed -i '1i Port 2222' /etc/ssh/sshd_config && sshd -t
sed -i '1i AllowUsers admin' /etc/ssh/sshd_config && sshd -t
systemctl disable --now rpcbind.socket rpcbind.service && ufw deny 111
echo 'ALL: ALL' >> /etc/hosts.deny  # then whitelist in hosts.allow
sed -i 's/^SELINUX=permissive/SELINUX=enforcing/' /etc/selinux/config && setenforce 1
visudo  # remove the rule
systemctl edit web.service  # add a line
kubectl get clusterrolebinding x -o yaml > x.yaml && kubectl delete clusterrolebinding x  # review first
kubectl patch serviceaccount default -n demo -p '{"automountServiceAccountToken": false}'
kubectl label --dry-run=server namespace demo pod-security.kubernetes.io/enforce=baseline
lxc config set web security.nesting false
gpasswd -d alice docker
ufw deny 3306
sysctl -w net.ipv4.ip_forward=0
sysctl -w net.ipv4.conf.all.rp_filter=1
sysctl -w kernel.kexec_load_disabled=1
rmmod bluetooth
echo 'blacklist usb-storage' >> /etc/modprobe.d/anzen-blacklist.conf
EOF
}

@test "ansible: no findings give a valid playbook without steps" {
    need_yaml
    run generate_ansible_playbook "$PB"
    [ "$output" = "0" ]
    q 'assert steps == [] and play["hosts"] == "web-01"'
}

@test "ansible: OK, INFO and findings without a remedy are left out" {
    need_yaml
    ok "fine"; remedy "echo no"
    info "note"; remedy "echo no"
    fail "no remedy"
    fail "real"; remedy "echo yes"
    run generate_ansible_playbook "$PB"
    [ "$output" = "1" ]
    q 'assert len(steps) == 1 and "real" in steps[0]["name"]'
}

@test "ansible: the playbook is readable by its owner only" {
    fail "issue"; remedy "echo fix"
    generate_ansible_playbook "$PB" >/dev/null
    [ "$(stat -c %a "$PB")" = "600" ]
}

@test "ansible: a host name cannot select other machines" {
    local h
    for h in all '*' 'a,b' '{{ x }}' "a'b" ''; do
        _hostname() { echo "$h"; }
        generate_ansible_playbook "$PB" >/dev/null
        grep -qx "  hosts: 'audited-host'" "$PB"
    done
}

@test "ansible: the same steps are MANUAL as in remediate.sh, and none can run" {
    need_yaml
    local line n=0
    while IFS= read -r line; do
        fail "finding $n:"; remedy "$line"; n=$((n + 1))
    done < <(all_remedies; manual_remedies)
    [ "$n" -gt 60 ]
    generate_remediate_script "$BATS_TEST_TMPDIR/r.sh" > "$BATS_TEST_TMPDIR/n1"
    generate_ansible_playbook "$PB" > "$BATS_TEST_TMPDIR/n2"
    cmp "$BATS_TEST_TMPDIR/n1" "$BATS_TEST_TMPDIR/n2"
    grep -A1 '^# MANUAL: ' "$BATS_TEST_TMPDIR/r.sh" | sed -n 's/^#   //p' > "$BATS_TEST_TMPDIR/m1"
    [ "$(wc -l < "$BATS_TEST_TMPDIR/m1")" -ge 23 ]
    q '
for t in steps:
    if "manual" in t["tags"] or "advice" in t["tags"]:
        assert set(t) == {"name", "tags", "ansible.builtin.debug"}, t
    if "manual" in t["tags"]:
        print(t["ansible.builtin.debug"]["msg"][1])' > "$BATS_TEST_TMPDIR/m2"
    diff "$BATS_TEST_TMPDIR/m1" "$BATS_TEST_TMPDIR/m2"
}

@test "ansible: the same files are copied aside as in remediate.sh" {
    need_yaml
    local line n=0
    while IFS= read -r line; do
        fail "finding $n:"; remedy "$line"; n=$((n + 1))
    done < <(all_remedies)
    generate_remediate_script "$BATS_TEST_TMPDIR/r.sh" >/dev/null
    generate_ansible_playbook "$PB" >/dev/null
    sed -n 's/^_anzen_bak //p' "$BATS_TEST_TMPDIR/r.sh" > "$BATS_TEST_TMPDIR/b1"
    [ -s "$BATS_TEST_TMPDIR/b1" ]
    q '
for s in cmds():
    f = s.get("environment", {}).get("ANZEN_FILE")
    if f: print(f)' > "$BATS_TEST_TMPDIR/b2"
    diff "$BATS_TEST_TMPDIR/b1" "$BATS_TEST_TMPDIR/b2"
    # and sshd_config is tested after each change to it
    [ "$(grep -cx '_anzen_sshd_check' "$BATS_TEST_TMPDIR/r.sh")" = "$(grep -c 'Put sshd_config back' "$PB")" ]
}

@test "ansible: known simple commands become native modules" {
    need_yaml
    fail "a"; remedy "chmod 600 /etc/ssh/key"
    fail "b"; remedy "chmod o-w /srv/a"
    fail "c"; remedy "systemctl enable --now auditd"
    fail "d"; remedy "apt-get install -y auditd audispd-plugins && systemctl enable --now auditd"
    fail "e"; remedy "sysctl -w net.ipv4.tcp_syncookies=1 && echo 'net.ipv4.tcp_syncookies=1' >> /etc/sysctl.d/99-anzen-hardening.conf"
    generate_ansible_playbook "$PB" >/dev/null
    q '
mods = [[k for s in t["block"] if "aside" not in s["name"] for k in s if k.startswith("ansible.builtin.")] for t in steps]
b = "ansible.builtin."
assert mods == [[b+"file"], [b+"file"], [b+"systemd"], [b+"apt", b+"systemd"], [b+"shell", b+"lineinfile"]], mods
assert steps[0]["block"][0][b+"file"] == {"path": "/etc/ssh/key", "mode": "600"}
assert steps[3]["block"][0][b+"apt"]["name"] == ["auditd", "audispd-plugins"]
f = steps[4]["block"][-1][b+"lineinfile"]
assert f["line"] == "net.ipv4.tcp_syncookies=1" and f["regexp"] == r"^\s*net\.ipv4\.tcp_syncookies\s*=", f'
}

@test "ansible: anything else keeps its original command" {
    need_yaml
    cat > "$BATS_TEST_TMPDIR/in" <<'EOF'
chmod 755 /srv/dir
chmod 600 /srv/a /srv/b
chmod 600 /srv/a\ b
chmod 600 /srv/a; id
chmod 600 /srv/a && id
apt-get install -y --only-upgrade openssl
apt-get remove --purge gcc
systemctl enable --now a b
sysctl -w kernel.x="$(id)"
echo 'kernel.x=1' >> /etc/sysctl.d/../passwd
EOF
    local line
    while IFS= read -r line; do fail "x"; remedy "$line"; done < "$BATS_TEST_TMPDIR/in"
    generate_ansible_playbook "$PB" >/dev/null
    q '
for s in cmds():
    if "aside" in s["name"]: continue
    c = s["ansible.builtin.shell"]["cmd"]
    assert type(c) is U
    print(c.split("\n")[1][2:])' > "$BATS_TEST_TMPDIR/out"
    diff "$BATS_TEST_TMPDIR/in" "$BATS_TEST_TMPDIR/out"
}

# Messages and sections with everything YAML or Jinja could trip over
hostile_findings() {
    local pwn="{{ lookup('pipe','touch $BATS_TEST_TMPDIR/pwned') }}" v
    HOSTILE=("$pwn" "{% for x in y %}" "{# open" "a: b # c" "'\"\`\$(id)\\" "100% %s %(x)s" "- x" "&a *a !!python/object:os.system"
             $'esc \e[31m bell \a del \x7f cr \r' $'bad utf8 \xff\xc3\x28 \xed\xa0\x80 \xc0\xaf'
             $'c1 \xc2\x85 ls \xe2\x80\xa8 rlo \xe2\x80\xae bom \xef\xbb\xbf nc \xef\xbf\xbf' "ăîșț → 日本 🙂")
    for v in "${HOSTILE[@]}"; do
        CURRENT_SECTION="S $v"
        fail "msg $v";    remedy "printf '%s\\n' $(_q "$v") >> $BATS_TEST_TMPDIR/seen  # note $v"
        fail "manual $v"; remedy "kill 1  # $v"
        fail "advice $v"; remedy "# look at $v"
    done
    CURRENT_SECTION="never"
    fail "special tag"; remedy "echo never-ran >> $BATS_TEST_TMPDIR/seen"
}

@test "ansible: hostile text keeps the YAML valid and is never a template" {
    need_yaml
    hostile_findings
    run generate_ansible_playbook "$PB"
    [ "$output" = "37" ]
    q '
import json
assert len(steps) == 37
def walk(v, path=""):
    if isinstance(v, dict):
        for k, x in v.items(): walk(x, path + "/" + str(k))
    elif isinstance(v, list):
        for x in v: walk(x, path)
    elif isinstance(v, str) and type(v) is not U:
        assert "lookup(" not in v and "{%" not in v and "{#" not in v, (path, v)
walk(steps)
assert all(type(t["name"]) is U for t in steps)
assert steps[-1]["tags"][0] == "section-never"
assert "ăîșț → 日本 🙂" in steps[33]["name"]
assert "\\x1b[31m" in steps[24]["name"]
assert "\\xe2\\x80\\xae" in steps[30]["name"]'
}

@test "ansible: a real run passes hostile values unchanged and evaluates nothing" {
    need_ansible
    hostile_findings
    generate_ansible_playbook "$PB" >/dev/null
    run play --syntax-check
    [ "$status" -eq 0 ]
    run play --check
    [ "$status" -eq 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/seen" ]
    run play
    echo "$output"
    [ "$status" -eq 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/pwned" ]
    # the running task is named after its finding, as text
    [[ "$output" == *"TASK [[FAIL] msg {{ lookup("* ]]
    { printf '%s\n' "${HOSTILE[@]}"; echo never-ran; } > "$BATS_TEST_TMPDIR/want"
    cmp "$BATS_TEST_TMPDIR/want" "$BATS_TEST_TMPDIR/seen"
}

@test "ansible: a failing step is reported, the rest still run, the play fails" {
    need_ansible
    fail "first";  remedy "false"
    fail "asks";   remedy "read -r answer && touch $BATS_TEST_TMPDIR/answered"
    fail "second"; remedy "touch $BATS_TEST_TMPDIR/second"
    generate_ansible_playbook "$PB" >/dev/null
    run play
    echo "$output"
    [ "$status" -ne 0 ]
    [[ "$output" == *"2 step(s) failed"* ]]
    [ -e "$BATS_TEST_TMPDIR/second" ]
    [ ! -e "$BATS_TEST_TMPDIR/answered" ]
}

@test "ansible: native steps change the host once, and --check changes nothing" {
    need_ansible
    local f="$BATS_TEST_TMPDIR/f" conf=/etc/sysctl.d/99-anzen-hardening.conf
    # a sysctl that keeps its value in a file: the container cannot set real ones
    mkdir -p "$BATS_TEST_TMPDIR/bin"; echo 0 > "$BATS_TEST_TMPDIR/val"
    cat > "$BATS_TEST_TMPDIR/bin/sysctl" <<EOF
#!/bin/sh
if [ "\$1" = -n ]; then cat $BATS_TEST_TMPDIR/val; else echo "\${2#*=}" > $BATS_TEST_TMPDIR/val; echo "\$2"; fi
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/sysctl"
    touch "$f"; chmod 666 "$f"
    printf 'net.ipv4.tcp_syncookies = 0\n' > "$conf"
    fail "a"; remedy "chmod o-w $f"
    fail "b"; remedy "sysctl -w net.ipv4.tcp_syncookies=1 && echo 'net.ipv4.tcp_syncookies=1' >> $conf"
    generate_ansible_playbook "$PB" >/dev/null
    PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    run play --check
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$f")" = 666 ]
    [ "$(cat "$conf")" = "net.ipv4.tcp_syncookies = 0" ]
    run play
    echo "$output"
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$f")" = 664 ]
    [ "$(cat "$conf")" = "net.ipv4.tcp_syncookies=1" ]
    [ "$(cat "$BATS_TEST_TMPDIR/val")" = 1 ]
    grep -qr 'tcp_syncookies = 0' /var/backups/anzen-remediate-*"$conf"
    sleep 1
    run play
    [[ "$output" == *"changed=1 "* ]]   # only the new backup copy
    rm -rf "$conf" /var/backups/anzen-remediate-*
}

@test "ansible: sshd_config that sshd rejects is put back" {
    need_ansible
    command -v sshd >/dev/null || skip "sshd not installed"
    mkdir -p /run/sshd; ssh-keygen -A >/dev/null
    cp /etc/ssh/sshd_config "$BATS_TEST_TMPDIR/before"
    fail "x"; remedy "sed -i '1i NoSuchOption yes' /etc/ssh/sshd_config && sshd -t && touch $BATS_TEST_TMPDIR/reloaded"
    fail "y"; remedy "sed -i '1i X11Forwarding no' /etc/ssh/sshd_config && sshd -t"
    generate_ansible_playbook "$PB" >/dev/null
    run play
    echo "$output"
    [ "$status" -ne 0 ]
    [[ "$output" == *"backup restored"* ]]
    [ ! -e "$BATS_TEST_TMPDIR/reloaded" ]
    [ "$(head -1 /etc/ssh/sshd_config)" = "X11Forwarding no" ]
    tail -n +2 /etc/ssh/sshd_config | cmp - "$BATS_TEST_TMPDIR/before"
    cp "$BATS_TEST_TMPDIR/before" /etc/ssh/sshd_config
    rm -rf /var/backups/anzen-remediate-*
}

@test "ansible: --ansible writes the playbook next to the reports" {
    run "$ANZEN_DIR/anzen.sh" --check=path_check --quiet --no-color --ansible
    local f
    f=$(sed -n 's/^ *Ansible *: \(.*\.yml\) (.*/\1/p' <<< "$output")
    [ -f "$f" ]
    grep -q '^- name: Anzen remediation$' "$f"
    rm -f "$f"
}
