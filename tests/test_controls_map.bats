#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# tests/test_controls_map.bats — format of lib/data/controls.tsv: five columns,
# ISO/IEC 27001:2022 and NIS2 references, and readers that use column 3 only

setup() {
    ANZEN_DIR="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
    MAP="$ANZEN_DIR/lib/data/controls.tsv"
    FINDINGS_FILE="$BATS_TEST_TMPDIR/findings.tsv"
    export ANZEN_DIR FINDINGS_FILE
    # shellcheck disable=SC1091
    source "$ANZEN_DIR/lib/controls.sh"
}

# _bad_lines FILE — every rule a data line breaks, one per line
_bad_lines() {
    awk -F'\t' '
        function bad(why) { print NR ": " why }
        /^[[:space:]]*(#|$)/ { next }
        NF != 5 { bad(NF " columns"); next }
        {
            for (i = 1; i <= 5; i++) if ($i == "") bad("column " i " is empty")
            if ($4 != "-") {
                n = split($4, v, ", ")
                for (i = 1; i <= n; i++) {
                    if (v[i] !~ /^A\.[5-8]\.[1-9][0-9]?$/) { bad("ISO format: " v[i]); continue }
                    split(v[i], p, ".")
                    max = p[2] == 5 ? 37 : p[2] == 6 ? 8 : p[2] == 7 ? 14 : 34
                    if (p[3] + 0 > max) bad("not in the 2022 edition: " v[i])
                    if (seen[NR, v[i]]++) bad("twice: " v[i])
                }
            }
            if ($5 != "-") {
                n = split($5, v, ", ")
                for (i = 1; i <= n; i++) {
                    if (v[i] !~ /^Art\. 21\(2\)\([a-j]\)$/) bad("NIS2 format: " v[i])
                    if (seen[NR, v[i]]++) bad("twice: " v[i])
                }
            }
        }' "$1"
}

@test "controls map: every line has five columns with valid references" {
    [ "$(grep -vcE '^[[:space:]]*(#|$)' "$MAP")" -gt 0 ]
    run _bad_lines "$MAP"
    [ "$status" -eq 0 ]
    [ -z "$output" ] || { echo "$output"; false; }
}

@test "controls map: the format check finds each kind of error" {
    local line
    while IFS= read -r line; do
        printf "$line\n" > "$BATS_TEST_TMPDIR/map"
        [ -n "$(_bad_lines "$BATS_TEST_TMPDIR/map")" ] || { echo "accepted: $line"; false; }
    done <<'EOF'
S\t.\tNIST X
S\t.\tNIST X\tA.8.9
S\t.\tNIST X\tA.8.9\tArt. 21(2)(e)\tmore
S\t.\tNIST X\t\tArt. 21(2)(e)
S\t.\tNIST X\tA.8.35\tArt. 21(2)(e)
S\t.\tNIST X\tA.5.38\tArt. 21(2)(e)
S\t.\tNIST X\tA.6.9\tArt. 21(2)(e)
S\t.\tNIST X\tA.7.15\tArt. 21(2)(e)
S\t.\tNIST X\tA.9.1\tArt. 21(2)(e)
S\t.\tNIST X\tA.8.9,A.8.20\tArt. 21(2)(e)
S\t.\tNIST X\tA.8.9, A.8.9\tArt. 21(2)(e)
S\t.\tNIST X\tA.8.9\tArt. 21(2)(k)
S\t.\tNIST X\tA.8.9\tArt. 21(2)(e)(i)
S\t.\tNIST X\tA.8.9\t21(2)(e)
EOF
    printf 'S\t.\tNIST X\t-\t-\nS\t.\tNIST X\tA.5.37, A.6.8, A.7.14, A.8.34\tArt. 21(2)(a), Art. 21(2)(j)\n' > "$BATS_TEST_TMPDIR/map"
    [ -z "$(_bad_lines "$BATS_TEST_TMPDIR/map")" ]
}

@test "controls map: _findings_controls gives the same output with and without the new columns" {
    local s old new
    while IFS= read -r s; do
        printf 'WARN\t%s\t%s\tid\t\n' \
            "$s" "PermitRootLogin yes" "$s" "PasswordAuthentication: yes" "$s" "Sudo logging not configured" \
            "$s" "Guest account enabled" "$s" "System reboot required" "$s" "no second factor" \
            "$s" "in no backup job" "$s" "firewall is off" "$s" "API token" "$s" "repository" "$s" "x"
    done < <(grep -rhoE 'section "[^"$]+' "$ANZEN_DIR/lib/checks" "$ANZEN_DIR/plugins" "$ANZEN_DIR/macos/anzen-macos.sh" \
             | sed 's/^section "//' | sort -u; echo BitLocker) > "$FINDINGS_FILE"
    cut -f1-3 "$MAP" > "$BATS_TEST_TMPDIR/three.tsv"
    old=$(ANZEN_CONTROLS_FILE="$BATS_TEST_TMPDIR/three.tsv" _findings_controls)
    new=$(_findings_controls)
    [ "$old" = "$new" ]
    grep -qx 'NIST SC-28; CIS 3.11' <<< "$new"
    ! grep -qE $'\t|A\.[5-8]\.|Art\.' <<< "$new" || false
}

@test "controls map: the Windows and macOS editions read column 3 only" {
    # macOS shares lib/controls.sh; Windows accepts longer lines and takes field 3
    grep -qF '. "$ROOT_DIR/lib/controls.sh"' "$ANZEN_DIR/macos/anzen-macos.sh"
    grep -qF '$f.Count -ge 3' "$ANZEN_DIR/windows/anzen.ps1"
    grep -qF 'Controls = $f[2] }' "$ANZEN_DIR/windows/anzen.ps1"
}
