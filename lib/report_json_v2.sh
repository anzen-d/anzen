#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# lib/report_json_v2.sh — findings in the v2 format (docs/finding-v2.md,
# schema/report-v2.schema.json)

# _remedy_reviews — one "R<reason>" line per finding: why its remedy must not
# run unattended, empty when it may. One subshell for the whole file
_remedy_reviews() {
    local line
    while IFS= read -r line; do
        printf R
        _remedy_manual_reason "${line##*$'\t'}"
        echo
    done < "$FINDINGS_FILE" | grep '^R'
}

# _v2_coverage — the "coverage" line from $FINDINGS_FILE.run. Nothing when no
# module is in it: then nobody knows what ran
_v2_coverage() {
    local root=false
    [ -s "${FINDINGS_FILE}.run" ] || return 0
    [ "$EUID" -eq 0 ] && root=true
    LC_ALL=C awk -F'\t' -v root="$root" '
        function list(kind) { return "\"" (kind == "cut" ? "checks_cut" : "modules_" kind) "\": [" out[kind] "]" }
        {
            name = $2
            if ($1 == "cut") { if (name !~ /^[a-z0-9_]+(\.[a-z0-9_]+)+$/) next }
            else { name = tolower(name); gsub(/[^a-z0-9_]/, "_", name); modules++ }
            if (name in seen) next
            seen[name] = 1; out[$1] = out[$1] (out[$1] == "" ? "" : ", ") "\"" name "\""
        }
        END {
            if (modules) printf "  \"coverage\": {\"privileged\": %s, %s, %s, %s, %s},\n", root, \
                list("run"), list("not_selected"), list("failed"), list("cut")
        }' "${FINDINGS_FILE}.run"
}

generate_json_v2_report() {
    local data="${ANZEN_DIR:-.}/lib/data"
    local checks=${ANZEN_CHECKS_FILE:-$data/checks.tsv}
    local controls=${ANZEN_CONTROLS_FILE:-$data/controls.tsv}
    local meta="${FINDINGS_FILE}.meta" lines meta_lines=0
    [ -f "$checks" ]   || checks=/dev/null
    [ -f "$controls" ] || controls=/dev/null
    lines=$(wc -l < "$FINDINGS_FILE")
    [ -f "$meta" ] && meta_lines=$(wc -l < "$meta")
    if [ "$lines" -ne "$meta_lines" ]; then
        echo "[WARN] v2 report: $lines findings but $meta_lines metadata lines, metadata ignored" >&2
        meta=/dev/null
    fi
    [ -f "$meta" ] || meta=/dev/null

    # LC_ALL=C: awk works on bytes, so u8() can find invalid UTF-8
    LC_ALL=C V2_HOST=$(_hostname) V2_OS=${OS_PRETTY:-} V2_SYSTEM="${OS_ID:-} ${OS_VERSION:-}" V2_KERNEL=$(uname -r) V2_ARCH=$(uname -m) \
    V2_VERSION=${ANZEN_VERSION:-} V2_NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ) V2_COVERAGE=$(_v2_coverage) awk -F'\t' '
        # u8(V) — V with control bytes removed and every byte that is not part
        # of a valid UTF-8 sequence replaced by U+FFFD
        function u8(v,    out, i, n, b, c, len, k, ok) {
            gsub(/[\001-\037]/, "", v)
            if (v !~ /[^ -~]/) return v
            n = length(v); out = ""
            for (i = 1; i <= n; i += len) {
                c = substr(v, i, 1); len = 1
                if (!(c in ord)) { out = out c; continue }
                b = ord[c]
                len = (b >= 194 && b <= 223) ? 2 : (b >= 224 && b <= 239) ? 3 : (b >= 240 && b <= 244) ? 4 : 1
                ok = (len > 1 && i + len - 1 <= n)
                for (k = 1; ok && k < len; k++) {
                    c = ord[substr(v, i + k, 1)] + 0
                    if (c < 128 || c > 191) ok = 0
                    # Overlong forms, surrogates, above U+10FFFF
                    else if (k == 1 && ((b == 224 && c < 160) || (b == 237 && c > 159) ||
                                        (b == 240 && c < 144) || (b == 244 && c > 143))) ok = 0
                }
                if (ok) out = out substr(v, i, len)
                else { out = out "\357\277\275"; len = 1 }
            }
            return out
        }
        function str(v) {
            v = u8(v); gsub(/\\/, "&&", v); gsub(/"/, "\\\"", v)
            return "\"" v "\""
        }
        function slug(v) {
            v = tolower(v); gsub(/[^a-z0-9]+/, "_", v); gsub(/^_+|_+$/, "", v)
            return v == "" ? "general" : v
        }
        # refs(LIST, KIND) — JSON array of the valid, distinct references
        function refs(v, kind,    a, n, i, r, out, seen) {
            n = split(v, a, ","); out = ""
            for (i = 1; i <= n; i++) {
                r = a[i]; gsub(/^[ ]+|[ ]+$/, "", r)
                if (kind == "iso") { if (r !~ /^A\.[5-8]\.[1-9][0-9]?$/) continue }
                else {
                    # "i", "(i)" and "Art. 21(2)(i)" name the same point
                    if (r !~ /^(Art\. 21\(2\))?\(?[a-j]\)?$/) continue
                    gsub(/^Art\. 21\(2\)|[()]/, "", r); r = "Art. 21(2)(" r ")"
                }
                if (r in seen) continue
                seen[r] = 1; out = out (out == "" ? "" : ", ") "\"" r "\""
            }
            return "[" out "]"
        }
        # Section numbers of the Ubuntu benchmark hold for that release only;
        # the Docker and Kubernetes benchmarks do not depend on the host system
        function cis(v,    a) {
            if (split(v, a, "|") != 3 || a[1] == "" || a[2] == "" || a[3] !~ /^[0-9]+(\.[0-9]+)*$/) return "[]"
            if (a[1] == "CIS Ubuntu Linux 24.04 LTS Benchmark" && ENVIRON["V2_SYSTEM"] != "ubuntu 24.04") return "[]"
            return "[{\"name\": " str(a[1]) ", \"version\": " str(a[2]) ", \"section\": " str(a[3]) "}]"
        }
        function cvss(v,    a) {
            if (split(v, a, "|") != 3 || a[1] !~ /^(2\.0|3\.0|3\.1|4\.0)$/ || a[3] == "" ||
                a[2] !~ /^([0-9]|10)(\.[0-9]+)?$/ || a[2] + 0 > 10) return "null"
            return "{\"version\": \"" a[1] "\", \"score\": " a[2] ", \"vector\": " str(a[3]) "}"
        }
        # Without f_evidence the v1 message is what was seen: the title alone
        # would lose the file, user or port it names
        function evidence(v, module, msg,    a, f, n, i, out) {
            if (v == "") v = "command\037anzen --check=" module "\037" msg "\037false"
            n = split(v, a, "\036"); out = ""
            for (i = 1; i <= n; i++) {
                split(a[i], f, "\037")
                if (f[1] !~ /^(command|file|api|network|import)$/) f[1] = "command"
                if (f[2] == "") f[2] = "anzen"
                out = out (i > 1 ? ", " : "") "{\"type\": \"" f[1] "\", \"source\": " str(f[2]) \
                    ", \"value\": " str(f[3]) ", \"redacted\": " (f[4] == "true" ? "true" : "false") "}"
            }
            return "[" out "]"
        }
        # A remedy is a command with an optional "  # note"; one that starts
        # with # is advice only
        function steps(r, reason,    p, note, ask) {
            if (r ~ /^#/) {
                sub(/^#+ */, "", r)
                return u8(r) == "" ? "[]" : "[{\"order\": 1, \"type\": \"manual\", \"text\": " str(r) "}]"
            }
            note = ""
            if (p = index(r, "  #")) { note = substr(r, p + 3); r = substr(r, 1, p - 1); sub(/^ +/, "", note) }
            if (u8(r) == "") return "[]"
            # Also for a command with a placeholder, or one changed by u8()
            ask = (reason != "" || r ~ /<[A-Za-z_-]+>/ || u8(r) != r || tolower(note) ~ \
                /review|verify|inspect|investigate|unless|check |first|find |before|after/)
            if (note == "") note = "Run this command"
            if (reason != "") note = note " (" reason ")"
            return "[{\"order\": 1, \"type\": \"bash\", \"text\": " str(note) ", \"command\": " str(r) \
                ", \"requires_review\": " (ask ? "true" : "false") "}]"
        }
        # lookup(KIND, SECTION, MESSAGE) — number of the first matching line of
        # a map, 0 for none. The lines of a section are found once and kept
        function lookup(kind, s, m,    k, n, a, i) {
            k = kind SUBSEP s
            if (!(k in lines)) {
                lines[k] = ""
                for (i = 1; i <= count[kind]; i++) if (s ~ sre[kind, i]) lines[k] = lines[k] " " i
            }
            n = split(lines[k], a, " ")
            for (i = 1; i <= n; i++) if (m ~ mre[kind, a[i]]) return a[i]
            return 0
        }
        function add_map(kind) {
            count[kind]++
            sre[kind, count[kind]] = "^(" tolower($1) ")$"; mre[kind, count[kind]] = tolower($2)
        }

        BEGIN {
            for (i = 128; i < 256; i++) ord[sprintf("%c", i)] = i
            host = ENVIRON["V2_HOST"]; if (host == "") host = "unknown"
            now = ENVIRON["V2_NOW"]
            tool = str(ENVIRON["V2_VERSION"])
            printf "{\n  \"schema_version\": \"2.0\",\n  \"tool\": {\"name\": \"anzen\", \"version\": %s},\n", tool
            printf "  \"asset\": {\"asset_id\": %s, \"hostname\": %s, \"os\": %s, \"kernel\": %s, \"arch\": %s},\n", \
                str("host/" host), str(host), str(ENVIRON["V2_OS"]), str(ENVIRON["V2_KERNEL"]), str(ENVIRON["V2_ARCH"])
            printf "  \"generated_at\": \"%s\",\n", now
            if (ENVIRON["V2_COVERAGE"] != "") print ENVIRON["V2_COVERAGE"]
            printf "  \"findings\": ["
        }
        stage < 3 && /^[[:space:]]*(#|$)/ { next }
        stage == 1 {
            if (NF < 5) next
            add_map("check"); n = count["check"]
            id[n] = $3; severity[n] = $4; title[n] = $5; bench[n] = $6
            if (!($3 in by_id)) by_id[$3] = n
            next
        }
        stage == 2 { if (NF >= 3) { add_map("control"); iso[count["control"]] = $4; nis[count["control"]] = $5 }; next }
        stage == 3 { review[FNR] = substr($0, 2); next }
        stage == 4 { meta[FNR] = $0; next }
        {
            split("", m)
            if (FNR in meta) split(meta[FNR], m, "\t")
            else if ($1 == "OK") m[3] = "pass"
            else if ($1 != "INFO") m[3] = "fail"
            else if ($3 ~ /\[accepted until [0-9-]+: .*\]$/) m[3] = "accepted"
            status = m[3]
            if (status == "") next

            s = tolower($2); msg = tolower($3)
            module = m[1] == "" ? "anzen" : tolower(m[1]); gsub(/[^a-z0-9_]/, "_", module)
            check = m[2]
            if (check ~ /^[a-z0-9_]+(\.[a-z0-9_]+)+$/) c = by_id[check] + 0
            else {
                c = lookup("check", s, msg)
                check = (c && id[c] ~ /^[a-z0-9_]+(\.[a-z0-9_]+)+$/) ? id[c] : slug($2) ".other"
            }
            sev = c ? severity[c] : ""
            # An accepted finding is recorded as INFO: whether it was FAIL or
            # WARN is not known any more
            if (sev !~ /^(critical|high|medium|low|info)$/)
                sev = $1 == "FAIL" ? "high" : ($1 == "WARN" || status == "accepted") ? "medium" : "info"
            name = c ? title[c] : $3
            if (u8(name) == "") name = check
            asset = m[4] ~ /^[a-z0-9_]+\/./ ? m[4] : "host/" host
            rtype = m[5]; rname = m[6]
            if (rtype == "" || rname == "") { rtype = "host"; rname = host }
            k = lookup("control", s, msg)

            printf "%s\n    {\"schema_version\": \"2.0\", \"id\": %s, \"check_id\": \"%s\", \"module\": \"%s\"", \
                (written++ ? "," : ""), str($4), check, module
            printf ", \"source\": {\"tool\": \"anzen\", \"version\": %s}, \"status\": %s, \"severity\": \"%s\"", tool, str(status), sev
            printf ", \"cvss\": %s, \"title\": %s", cvss(m[7]), str(name)
            printf ", \"resource\": {\"asset_id\": %s, \"type\": %s, \"name\": %s}", str(asset), str(rtype), str(rname)
            printf ", \"evidence\": %s, \"remediation_steps\": %s", evidence(m[8], module, $3), steps($5, review[FNR])
            printf ", \"cis_benchmark\": %s", cis(c ? bench[c] : "")
            printf ", \"iso_27001_control\": %s, \"nis2_ref\": %s", refs(k ? iso[k] : "", "iso"), refs(k ? nis[k] : "", "nis2")
            printf ", \"observed_at\": \"%s\"}", now
        }
        END { printf "%s]\n}\n", (written ? "\n  " : "") }
    ' stage=1 "$checks" stage=2 "$controls" stage=3 <(_remedy_reviews) stage=4 "$meta" \
      stage=5 "$FINDINGS_FILE" | cat > "$1"   # cat: BusyBox awk does not notice a full disk
}

# check_json_v2_report FILE HOSTNAME ASSET_ID — print a v2 report that came from
# another host, with the asset ID of that host set to ASSET_ID. Fails unless
# every line is exactly what generate_json_v2_report writes (a change there
# needs the same change here) and the report speaks for HOSTNAME only.
# HOSTNAME and ASSET_ID are JSON-escaped, as in the v1 report. On failure the
# output is incomplete: drop it
check_json_v2_report() {
    # awk may stop at a NUL byte and call the rest fine
    [ "$(tr -d '\000' < "$1" | wc -c)" -eq "$(wc -c < "$1")" ] || return 1
    # The exact lines, for awk as constant expressions: gawk and BusyBox compile
    # one that is built inside awk again for every line. S: a string, N: a string
    # that is not empty, both as shape() leaves them
    local S='"[^"]*"' N='"[^"]+"' A='"[a-z0-9_]+\/[^"]+"' B='(true|false)' h='[0-9a-f]' d='[0-9]'
    local T="\"$d$d$d$d-$d$d-${d}${d}T$d$d:$d$d:$d${d}Z\"" ev step cis iso nis finding
    local M='"[a-z0-9_]+"' I='"[a-z0-9_]+(\.[a-z0-9_]+)+"' coverage
    coverage='  "coverage": \{"privileged": '$B', "modules_run": \[('$M'(, '$M')*)?\], "modules_not_selected": \[('$M'(, '$M')*)?\]'
    coverage+=', "modules_failed": \[('$M'(, '$M')*)?\], "checks_cut": \[('$I'(, '$I')*)?\]\},'
    ev='\{"type": "(command|file|api|network|import)", "source": '$N', "value": '$S', "redacted": '$B'\}'
    step='\{"order": [1-9]'$d'*, "type": ("manual", "text": '$N'|"(bash|powershell|ansible)", "text": '$N', "command": '$N', "requires_review": '$B')\}'
    cis='\{"name": '$N', "version": '$N', "section": "'$d'+(\.'$d'+)*"\}'
    iso='"A\.[5-8]\.[1-9]'$d'?"' nis='"Art\. 21\(2\)\([a-j]\)"'
    finding='    \{"schema_version": "2\.0", "id": "[a-z0-9-]+-'$h$h$h$h$h$h$h$h'", "check_id": "[a-z0-9_]+(\.[a-z0-9_]+)+"'
    finding+=', "module": "[a-z0-9_]+", "source": \{"tool": '$N', "version": '$S'\}'
    finding+=', "status": "(pass|fail|error|manual|not_applicable|accepted)", "severity": "(critical|high|medium|low|info)"'
    finding+=', "cvss": (null|\{"version": "(2\.0|3\.0|3\.1|4\.0)", "score": ('$d'(\.'$d'+)?|10(\.0+)?), "vector": '$N'\})'
    finding+=', "title": '$N', "resource": \{"asset_id": '$A', "type": '$N', "name": '$N'\}'
    finding+=', "evidence": \[('$ev'(, '$ev')*)?\], "remediation_steps": \[('$step'(, '$step')*)?\]'
    finding+=', "cis_benchmark": \[('$cis'(, '$cis')*)?\], "iso_27001_control": \[('$iso'(, '$iso')*)?\]'
    finding+=', "nis2_ref": \[('$nis'(, '$nis')*)?\], "observed_at": '$T'\},?'

    LC_ALL=C V2_HOST=$2 V2_ID=$3 awk '
        function fail() { bad = 1; exit 1 }
        # plain(V) — V with each escaped \ or " and each valid UTF-8 character as
        # "~", which no fixed value contains. Any other backslash, control or high
        # byte ends the check
        function plain(v) {
            gsub(/\\["\\]/, "~", v)
            if (v ~ /[^ -\177]/)
                gsub(/[\302-\337][\200-\277]|\340[\240-\277][\200-\277]|[\341-\354\356\357][\200-\277][\200-\277]|\355[\200-\237][\200-\277]|\360[\220-\277][\200-\277][\200-\277]|[\361-\363][\200-\277][\200-\277][\200-\277]|\364[\200-\217][\200-\277][\200-\277]/, "~", v)
            if (v ~ /[^ -\177]/ || index(v, "\\")) fail()
            return v
        }
        # shape(V) — plain(V) with long strings cut, so the expressions below see
        # little text. The "~" at the cut keeps it out of every fixed value.
        # Fails when an ISO or NIS2 reference is there twice
        function shape(v,    a, n, i, seen) {
            n = split(plain(v), a, "\""); v = a[1]
            for (i = 2; i <= n; i++) v = v "\"" (length(a[i]) > 200 ? substr(a[i], 1, 200) "~" : a[i])
            # From the end: the time, "observed_at", then the references
            for (i = n - 5; i > 1 && a[i] != "iso_27001_control"; i -= 2) {
                if (a[i] in seen) fail()
                seen[a[i]] = 1
            }
            return v
        }
        # A module or check is in the coverage line once
        function repeats(v,    a, n, i, seen) {
            n = split(v, a, "\"")
            for (i = 2; i < n; i += 2) if (a[i + 1] !~ /^:/ && seen[a[i]]++) return 1
            return 0
        }
        # Put ASSET_ID after KEY, where the ID of HOSTNAME stands now
        function set_id(key,    p, rest) {
            p = index($0, key) + length(key); rest = substr($0, p)
            if (index(rest, own) == 1) $0 = substr($0, 1, p - 1) id substr(rest, length(own) + 1)
            else if (key ~ /^  "asset"/ || rest ~ /^"host\//) fail()
        }
        BEGIN {
            own = "\"host/" ENVIRON["V2_HOST"] "\""
            id = "\"" ENVIRON["V2_ID"] "\""
        }
        NR <= 6 + covered {
            head = plain($0)
            # Not there when the writer does not know what ran
            if (NR == 6 && head ~ /^'"$coverage"'$/) { if (repeats(head)) fail(); covered = 1; print; next }
            if (NR == 1 && head != "{") fail()
            if (NR == 2 && head != "  \"schema_version\": \"2.0\",") fail()
            if (NR == 3 && head !~ /^  "tool": \{"name": '"$N"', "version": '"$S"'\},$/) fail()
            if (NR == 4 && head !~ /^  "asset": \{"asset_id": '"$A"', "hostname": '"$N"', "os": '"$S"', "kernel": '"$S"', "arch": '"$S"'\},$/) fail()
            if (NR == 5 && head !~ /^  "generated_at": '"$T"',$/) fail()
            if (NR == 6 + covered && head !~ /^  "findings": \[\]?$/) fail()
            if (NR == 4) {
                if (index($0, ", \"hostname\": \"" ENVIRON["V2_HOST"] "\", \"os\": ") == 0) fail()
                set_id("  \"asset\": {\"asset_id\": ")
            }
            if (NR == 6 + covered) { more = /\[$/; closed = !more }
            print; next
        }
        closed == 1 { if ($0 != "}") fail(); closed = 2; print; next }
        closed == 2 { fail() }
        $0 == "  ]" { if (more || NR == 7 + covered) fail(); closed = 1; print; next }
        {
            if (!more) fail()
            if (shape($0) !~ /^'"$finding"'$/) fail()
            more = /,$/
            set_id(", \"resource\": {\"asset_id\": ")
            print
        }
        END { exit (bad || closed != 2) }' "$1"
}
