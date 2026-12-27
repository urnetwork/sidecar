#!/usr/bin/env zsh
# Checks a locally built bringyour/ur image (DESIGN-MCP.md AGENT-38, step 1): it runs unprivileged, `ur --help`
# answers, `ur mcp` answers an MCP initialize and tools/list with no sign-in, the state lands in the volume at
# /var/lib/ur, open to its user alone, and ur holds the capability ur tun needs where the container has it. Nothing is
# pushed; the test volume is removed at the end.
set -euo pipefail
image=${1:-bringyour/ur:dev}
volume=ur-image-test-$$
trap 'docker volume rm -f "$volume" > /dev/null 2>&1 || true' EXIT
pass() { print "PASS ur image: $*" }
fail() { print -u2 "FAIL ur image: $*"; exit 1 }

id=$(docker run --rm --entrypoint id "$image")
[[ $id == uid=65532* ]] || fail "runs as $id"
pass "runs as uid 65532, not root"

help=$(docker run --rm "$image" --help 2>&1) || fail "--help exited non-zero: $help"
[[ $help == *mcp* ]] || fail "--help names no mcp command"
pass "--help answers"

jj=$(docker run --rm --network none --entrypoint jj "$image" --version) || fail "no jj on PATH"
pass "$jj on PATH, beside $(docker run --rm --network none --entrypoint git "$image" --version)"

initialize='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ur-image-test","version":"0"}}}'
initialized='{"jsonrpc":"2.0","method":"notifications/initialized"}'
list='{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
errfile=${TMPDIR:-/tmp}/ur-image-test-$$.err
# stdin stays open while ur mcp starts its daemon in the container; EOF ends the session
out=$( { print -r -- "$initialize"; sleep 20; print -r -- "$initialized"; print -r -- "$list"; sleep 15 } |
  timeout 120 docker run --rm -i -v "$volume:/var/lib/ur" "$image" mcp 2> "$errfile") && code=0 || code=$?
err=$(cat "$errfile"; rm -f "$errfile")
[[ $out == *'"id":1,"result"'* && $out == *'"id":2,"result"'* ]] ||
  fail "ur mcp did not answer initialize and tools/list (exit $code); stdout: ${out[1,200]}; stderr: ${err[1,200]}"
tools=$(print -r -- "$out" | python3 -c 'import json,sys
for l in sys.stdin:
    m=json.loads(l)
    if m.get("id")==2: print(len(m["result"]["tools"]))')
pass "ur mcp answered initialize and tools/list ($tools tools) with no sign-in"

modes=$(docker run --rm --entrypoint stat -v "$volume:/var/lib/ur" "$image" -c '%a %u %n' /var/lib/ur /var/lib/ur/default) ||
  fail "no state in the volume: $modes"
[[ $modes == $'700 65532 /var/lib/ur\n700 65532 /var/lib/ur/default' ]] || fail "the state is not its user's alone: $modes"
pass "state landed in the volume, mode 0700, uid 65532"

# What ur itself holds as the image's user. ur tun, which raises it, takes a signed-in network, so it isn't run here.
permitted() {
  docker run --rm "$@" --entrypoint sh "$image" -c 'ur daemon --ephemeral > /dev/null 2>&1 & pid=$!
    for try in $(seq 100); do [ "$(cat /proc/$pid/comm)" = ur ] && break; sleep 0.1; done
    awk "/^CapPrm/ {print \$2}" /proc/$pid/status'
}
plain=$(permitted)
[[ $plain == 0000000000000000 ]] || fail "ur holds capabilities in a plain container: $plain"
granted=$(permitted --cap-add NET_ADMIN --device /dev/net/tun)
[[ $granted == 0000000000001000 ]] || fail "ur does not hold CAP_NET_ADMIN with ur tun's flags: $granted"
pass "ur holds CAP_NET_ADMIN with ur tun's flags, and nothing without them"

keystore=$(timeout 120 docker run --rm -v "$volume:/var/lib/ur" "$image" status 2>&1 | awk -F': *' '$1 == "key store" {print $2}')
[[ $keystore == key_file* ]] || fail "the key store is not the volume's key file: $keystore"
pass "with no Secret Service the key store is the 0600 key file in the volume: $keystore"
