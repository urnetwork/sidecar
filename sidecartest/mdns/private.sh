#!/usr/bin/env bash
set -euo pipefail

test "$#" = 6
test "$$" = 1
test "$(id -u)" = 0
test "$(/usr/bin/findmnt -rn -o PROPAGATION --target /)" = private
output=$1
case $2 in
    packets)
        test_timeout=120s
        export UR_MDNS_REFLECTOR_POLL_TEST=0
        ;;
    reflector-poll)
        test_timeout=150s
        export UR_MDNS_REFLECTOR_POLL_TEST=1
        ;;
    watch-lifecycle)
        test_timeout=150s
        export UR_MDNS_WATCH_LIFECYCLE_TEST=1
        ;;
    watch-peer-loss)
        test_timeout=150s
        export UR_MDNS_WATCH_PEER_LOSS_TEST=1
        ;;
    watch-partition)
        test_timeout=220s
        export UR_MDNS_WATCH_PARTITION_TEST=1
        ;;
    *) exit 2 ;;
esac
shift 2
scope=()
for namespace in net mnt pid uts; do
    host=$1
    shift
    current=$(readlink "/proc/self/ns/$namespace")
    [[ "$host" =~ ^$namespace:\[[0-9]+\]$ && "$current" =~ ^$namespace:\[[0-9]+\]$ ]]
    test "$host" != "$current"
    scope+=("$namespace $host $current")
done
test -c /dev/net/tun
test -x /usr/lib/systemd/systemd-resolved
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
test "$(ls -1 /sys/class/net)" = lo
hostname ur-mdns-fixture

# All resolver, D-Bus, daemon socket and test-state paths below are confined to these private mounts.
mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,size=16m tmpfs /run
mkdir -m 0755 -p /run/dbus /run/systemd/resolve /run/ur-mdns-packet/etc/systemd /run/ur-mdns-packet/out
mount --bind "$output" /run/ur-mdns-packet/out
mount -t tmpfs -o nosuid,nodev,noexec,mode=1777,size=96m tmpfs /tmp
state=/run/ur-mdns-packet
out=$state/out
cd "$state"
printf '%s\n' "${scope[@]}" > "$state/guard"
cat "$state/guard" > "$out/namespaces.txt"
cat > "$state/etc/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/bash
systemd-resolve:x:992:992:Private resolver:/:/usr/sbin/nologin
PASSWD
cat > "$state/etc/group" <<'GROUP'
root:x:0:
systemd-resolve:x:992:
GROUP
cat > "$state/etc/nsswitch.conf" <<'NSS'
passwd: files
group: files
hosts: files dns
NSS
printf '127.0.0.1 localhost\n::1 localhost\n' > "$state/etc/hosts"
printf 'options timeout:1 attempts:1\n' > "$state/etc/resolv.conf"
tr -d '-' < /proc/sys/kernel/random/uuid > "$state/etc/machine-id"
cat > "$state/etc/systemd/resolved.conf" <<'RESOLVED'
[Resolve]
DNS=
FallbackDNS=
LLMNR=no
MulticastDNS=yes
DNSStubListener=no
ReadEtcHosts=no
RESOLVED
mkdir -m 0755 "$state/etc/avahi"
printf '[reflector]\nenable-reflector=no\n' > "$state/etc/avahi/avahi-daemon.conf"
mount --bind "$state/etc" /etc
mount -o remount,bind,ro,nosuid,nodev,noexec /etc

ip link set dev lo up
ip link add mdns-lan type veth peer name mdns-peer
ip address add 192.0.2.1/24 dev mdns-lan
ip address add 192.0.2.2/24 dev mdns-peer
for name in mdns-lan mdns-peer; do
    ip link set dev "$name" allmulticast on
    ip link set dev "$name" up
done
ip -4 route add 224.0.0.251/32 dev mdns-lan
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
test "$(ls -1 /sys/class/net)" = $'lo\nmdns-lan\nmdns-peer'
test "$(cat /sys/class/net/mdns-lan/iflink)" = "$(cat /sys/class/net/mdns-peer/ifindex)"
test "$(cat /sys/class/net/mdns-peer/iflink)" = "$(cat /sys/class/net/mdns-lan/ifindex)"
ip -o link show

cat > "$state/dbus.conf" <<'DBUS'
<busconfig>
  <type>system</type>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow receive_sender="*"/>
    <allow send_destination="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.resolve1"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
  </policy>
  <policy user="systemd-resolve">
    <allow own="org.freedesktop.resolve1"/>
    <allow send_type="signal"/>
  </policy>
</busconfig>
DBUS
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket SYSTEMD_LOG_TARGET=console
export HOME=/tmp TMPDIR=/tmp XDG_CACHE_HOME=/tmp XDG_CONFIG_HOME=/tmp XDG_STATE_HOME=/tmp
/usr/bin/dbus-daemon --config-file="$state/dbus.conf" --nofork --nopidfile &
bus=$!
for ((i=0; i<80; i++)); do
    test ! -S /run/dbus/system_bus_socket || break
    kill -0 "$bus"
    sleep 0.05
done
test -S /run/dbus/system_bus_socket
chown 992:992 /run/systemd/resolve
/usr/bin/setpriv --reuid=992 --regid=992 --clear-groups --no-new-privs \
    --bounding-set=-all,+setpcap,+net_bind_service,+net_raw \
    --inh-caps=-all,+setpcap,+net_bind_service,+net_raw \
    --ambient-caps=-all,+setpcap,+net_bind_service,+net_raw \
    /usr/lib/systemd/systemd-resolved &
resolved=$!
ready=
for ((i=0; i<80; i++)); do
    kill -0 "$resolved"
    if /usr/bin/timeout 1s /usr/bin/resolvectl mdns > "$state/resolved-status"; then
        ready=yes
        break
    fi
    sleep 0.05
done
test "$ready" = yes
cat "$state/resolved-status"
/usr/bin/resolvectl mdns mdns-lan yes
/usr/bin/resolvectl mdns mdns-peer yes
export UR_MDNS_PACKET_TEST=1 UR_MDNS_CAPTURE_DIR="$out"
status=0
selector=TestLinuxDiscoveryProxyPacketsStayOnPrivateTun
if [[ ${UR_MDNS_WATCH_LIFECYCLE_TEST:-} == 1 ]]; then
    selector=TestLinuxDiscoveryWatchLifecycleOnPrivateTun
elif [[ ${UR_MDNS_WATCH_PEER_LOSS_TEST:-} == 1 ]]; then
    selector=TestLinuxDiscoveryWatchWithdrawsAfterPeerLoss
elif [[ ${UR_MDNS_WATCH_PARTITION_TEST:-} == 1 ]]; then
    selector=TestLinuxDiscoveryWatchWithdrawsDuringPeerPartition
fi
"$out/cli.test" -test.count=1 -test.timeout="$test_timeout" -test.v \
    -test.run="^$selector$" || status=$?
# PID 1's exit reaps the private bus and resolver even on an error.
exit "$status"
