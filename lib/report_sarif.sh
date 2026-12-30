#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# lib/report_sarif.sh — SARIF 2.1.0 output (GitHub/GitLab code-scanning compatible)

# Without control characters (colour codes in a banner): JSON does not allow them
_sarif_escape() {
    printf '%s\n' "$1" | LC_ALL=C tr -d '\001-\011\013-\037' | sed 's/\\/\\\\/g; s/"/\\"/g'
}

generate_sarif_report() {
    local output_file=$1
    # Space-separated seen list, not an associative array: Bash 3.2 (macOS edition)
    local seen_rules=" "
    local rules_json="" results_json=""
    local first_rule=true first_result=true

    # Controls come on fd 3, one line per finding (lib/controls.sh)
    local ctl props
    while IFS=$'\t' read -r level sec msg id _remedy && IFS= read -r ctl <&3; do
        [ "$level" = "OK"   ] && continue
        [ "$level" = "INFO" ] && continue

        local sarif_level
        case "$level" in
            FAIL) sarif_level="error"   ;;
            WARN) sarif_level="warning" ;;
            *)    sarif_level="note"    ;;
        esac

        local rule_id
        rule_id=$(printf '%s' "$sec" | tr '[:upper:] /' '[:lower:]--' | tr -cd 'a-z0-9-')

        if [[ "$seen_rules" != *" $rule_id "* ]]; then
            seen_rules+="$rule_id "
            $first_rule || rules_json+=','
            rules_json+=$(printf '{"id":"%s","name":"%s","defaultConfiguration":{"level":"%s"},"help":{"text":"Anzen check: %s"}}' \
                "$rule_id" "$(_sarif_escape "$sec")" "$sarif_level" "$(_sarif_escape "$sec")")
            first_rule=false
        fi

        props=""
        [ -n "$ctl" ] && props=$(printf ',"properties":{"controls":"%s"}' "$(_sarif_escape "$ctl")")
        $first_result || results_json+=','
        results_json+=$(printf '{"ruleId":"%s","level":"%s","message":{"text":"%s"},"partialFingerprints":{"anzenFindingId/v1":"%s"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"///%s"}}}]%s}' \
            "$rule_id" "$sarif_level" "$(_sarif_escape "$msg")" "$id" "$(_sarif_escape "$(_hostname)")" "$props")
        first_result=false
    done < "$FINDINGS_FILE" 3< <(_findings_controls)

    {
        printf '{\n'
        printf '  "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",\n'
        printf '  "version": "2.1.0",\n'
        printf '  "runs": [{\n'
        printf '    "tool": {"driver": {"name": "anzen", "version": "%s", "rules": [%s]}},\n' \
            "$ANZEN_VERSION" "$rules_json"
        printf '    "results": [%s]\n' "$results_json"
        printf '  }]\n'
        printf '}\n'
    } > "$output_file"

}
