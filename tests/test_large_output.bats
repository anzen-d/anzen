#!/usr/bin/env bats
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 The Anzen contributors
# "producer | grep -q" fails under pipefail when grep finds its match and stops
# before the producer has written everything: the match is then lost

setup() { export ANZEN_DIR="$BATS_TEST_DIRNAME/.."; }

@test "a match at the start of a large page is found" {
    source "$ANZEN_DIR/lib/checks/pentest_external.sh"
    set -o pipefail
    local page; page="<title>Gitea</title>$(head -c 300000 /dev/zero | tr '\0' 'x' | fold -w 100)"
    curl() { printf 'HTTP/1.1 200 OK\r\n'; }
    _http_body() { printf '%s\n' "$page"; }
    run _fingerprint_port 192.0.2.1 80
    [ "$output" = Gitea ]
}

@test "no check pipes a variable into grep -q" {
    run grep -nE "^[^#]*(echo|printf '%s(\\\\n)?') \"\\\$[^|]*\| *grep -[a-zA-Z]*q" \
        "$ANZEN_DIR"/anzen.sh "$ANZEN_DIR"/lib/*.sh "$ANZEN_DIR"/lib/checks/*.sh "$ANZEN_DIR"/lib/checks/runtimes/*.sh "$ANZEN_DIR"/plugins/*.sh
    echo "$output"
    [ "$status" -eq 1 ]
}
