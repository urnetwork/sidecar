#!/usr/bin/env bash

set -euo pipefail
umask 077

profile=packets
sandbox_timeout=140s
if [[ ${1:-} == --reflector-poll ]]; then
    profile=reflector-poll
    sandbox_timeout=170s
    shift
fi
if [[ $# -gt 1 || ${1:-} == -* || $(id -u) == 0 ]]; then
    echo 'usage from an ordinary user: sidecartest/mdns/run.sh [--reflector-poll] [workspace]' >&2
    exit 2
fi

fixture=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd -- "$fixture/../.." && pwd -P)
workspace=$(cd -- "${1:-$repo/..}" && pwd -P)
scratch=$(cd -- "${TMPDIR:-/tmp}" && pwd -P)
if [[ $scratch == /run || $scratch == /run/* ]]; then
    echo 'TMPDIR must be outside /run because the private namespace replaces that mount' >&2
    exit 2
fi
receipt=$(mktemp -d "$scratch/sidecar-mdns.XXXXXXXX")
printf 'Packet evidence directory %s\n' "$receipt"

require_pass() {
    local name=$1 file=$2
    if ! awk -v name="$name" '
        $0 == "=== RUN   " name { runs++ }
        index($0, "--- PASS: " name " (") == 1 { passes++ }
        END { if (runs != 1 || passes != 1) exit 1 }
    ' "$file"; then
        printf 'Expected one run and pass for %s in %s\n' "$name" "$file" >&2
        exit 1
    fi
}

inputs=$receipt/inputs
source_tree=$receipt/sources
trap 'rm -rf -- "$inputs" "$source_tree"; rm -f -- "$receipt/cli.test"' EXIT
mkdir "$inputs"
(
    cd -- "$repo"
    tar -cf - cli/discovery_{packet,browse,multicast,reflector}_linux_test.go sidecartest/mdns/{private.sh,source-pins.txt,SHA256SUMS}
) | tar -xf - -C "$inputs"
(
    cd -- "$inputs"
    sha256sum -c sidecartest/mdns/SHA256SUMS
)
for name in lo mdns-lan mdns-peer ur-mdns; do
    touch "$receipt/$name.pcap"
done
touch "$receipt/namespaces.txt"
cp -- "$inputs/sidecartest/mdns/source-pins.txt" "$receipt/source-pins.txt"
cp -- "$inputs/sidecartest/mdns/SHA256SUMS" "$receipt/fixture.sha256"

materialize_sources() {
    local module commit checkout
    while read -r module commit; do
        checkout=$workspace/$module
        [[ $(git --no-replace-objects -C "$checkout" rev-parse "$commit^{commit}") == "$commit" ]] || return
        mkdir -p "$source_tree/$module" || return
        git --no-replace-objects -C "$checkout" archive --format=tar "$commit" |
            tar -xf - -C "$source_tree/$module" || return
    done < "$receipt/source-pins.txt"
}
if ! materialize_sources > "$receipt/source.log" 2>&1; then
    cat "$receipt/source.log" >&2
    exit 1
fi
test -f "$source_tree/sidecar/cli/go.mod"
for source in discovery_{packet,browse,multicast,reflector}_linux_test.go; do
    test ! -e "$source_tree/sidecar/cli/$source"
    install -m 0644 "$inputs/cli/$source" "$source_tree/sidecar/cli/"
done
if ! (
    cd -- "$source_tree/sidecar/cli" &&
    env GOENV=off GOWORK=off GOFLAGS= GOPROXY=off GOPRIVATE= GONOPROXY= GOSUMDB=off \
        GOVCS='*:off' GOTOOLCHAIN=local CGO_ENABLED=0 \
        go test -c -p 2 -o "$receipt/cli.test" .
) > "$receipt/build.log" 2>&1; then
    cat "$receipt/build.log" >&2
    exit 1
fi
rm -rf -- "$source_tree"
decoder=TestLinuxMdnsCaptureUsesUdpLength
"$receipt/cli.test" -test.count=1 -test.timeout=8s -test.v \
    -test.run="^$decoder$" > "$receipt/decoder.log" 2>&1
require_pass "$decoder" "$receipt/decoder.log"

namespaces=()
for namespace in net mnt pid uts; do
    namespaces+=("$(readlink "/proc/self/ns/$namespace")")
done
status=0
sudo -n /usr/bin/timeout --kill-after=8s "$sandbox_timeout" \
    /usr/bin/unshare --net --mount --pid --uts --fork --kill-child=SIGKILL --mount-proc --propagation private \
    /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C /bin/bash \
    "$inputs/sidecartest/mdns/private.sh" "$receipt" "$profile" "${namespaces[@]}" > "$receipt/test.log" 2>&1 || status=$?
printf '%s\n' "$status" > "$receipt/sandbox.exit"
cat "$receipt/test.log"
if [[ $status -ne 0 ]]; then
    exit "$status"
fi
require_pass TestLinuxDiscoveryProxyPacketsStayOnPrivateTun "$receipt/test.log"
awk -v profile="$profile" '
    /lo received its capture controls and no proxy marker/ { lo = 1 }
    /mdns-lan received its capture controls and no proxy marker/ { lan = 1 }
    /mdns-peer received its capture controls and no proxy marker/ { peer = 1 }
    /native TUN carried the complete IPv4 PTR\/SRV\/TXT\/A announcement and TTL-zero withdrawal/ { tun = 1 }
    /native IPv4 TUN browse delivered its correlated PTR\/SRV\/TXT\/A\/AAAA reply/ { browse4 = 1 }
    /native IPv6 TUN browse delivered its correlated PTR\/SRV\/TXT\/A\/AAAA reply/ { browse6 = 1 }
    /native IPv4 TUN multicast PTR and SRV replies received at UDP 5353/ { multicast4 = 1 }
    /native IPv6 TUN multicast PTR and SRV replies received at UDP 5353/ { multicast6 = 1 }
    /private Avahi reflector configuration suppressed native IPv4 and IPv6 proxy packets/ { suppressed = 1 }
    /native proxy recovered on the same TUN after disabling the reflector in the private file/ { recovered = 1 }
    /running native proxy reread enable-reflector=yes and suppressed both IP families/ { poll_on = 1 }
    /running native proxy reread enable-reflector=no and restored both IP families/ { poll_off = 1 }
    END {
        if (!(lo && lan && peer && tun && browse4 && browse6 && multicast4 && multicast6 && suppressed && recovered)) exit 1
        if (profile == "reflector-poll" && !(poll_on && poll_off)) exit 1
    }
' "$receipt/test.log"
(
    cd -- "$receipt"
    sha256sum lo.pcap mdns-lan.pcap mdns-peer.pcap ur-mdns.pcap namespaces.txt \
        source-pins.txt fixture.sha256 decoder.log test.log > packet-evidence.sha256
)
