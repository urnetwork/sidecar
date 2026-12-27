#!/bin/sh
# room-test.sh IMAGE KERNEL_PACKAGE TEST_PROGRAM: boots the built image's kernel and root with the core's test program and
# passes only where every test of the agents' container ran and passed there. The program is this commit's
# CGO_ENABLED=0 go test -c -tags ur_enclave . The image is never written, the guest has no network, and nothing is measured.
# The egress modes run in the same way from the terminal's program, built in cli/, with
# ROOM_TESTS='TestUrEnclaveEgressInTheRoom TestUrGatewayLookupsWhileTheFirstThreadIsApart'.
# It needs qemu-system-x86_64, /dev/kvm, mkfs.ext4, cpio, dpkg-deb, xz and go.
set -eu
if test "$#" -ne 3; then
    echo 'usage: room-test.sh IMAGE KERNEL_PACKAGE TEST_PROGRAM' >&2
    exit 2
fi
image=$1 package=$2 program=$3
recipe=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tests=${ROOM_TESTS:-'TestEnclaveContainerRunsInTheRoom TestEnclaveContainerReachesOnlyDns TestEnclaveContainerOutlivesThreads TestEnclaveContainerRootsAreApart
TestEnclaveContainerRootThatTakesNoFile TestEnclaveContainerAsRootEndsWithItsThread TestHarnessEnclaveFileToolsLinuxRootBound
TestEnclaveRootHandleKeepsSymlinkInside TestEnclaveContainerNestedUsernsRefused TestEnclaveContainerIoUringAndBpfOff
TestEnclaveContainerSpoofedSourceDropped TestEnclaveContainerListenInNamespace TestEnclaveContainerLeaderAndExecLeaf
TestEnclaveContainerExecLimitsHold TestEnclaveFirewallLive TestEnclaveFirewallEndsWhatDirectLetOut TestEnclaveDaemonRunsInTheRoom'}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

dpkg-deb -x "$package" "$work/kernel"
mkdir -p "$work/tree/modules"
if test -n "${ROOM_TEST_INIT:-}"; then
    cp "$ROOM_TEST_INIT" "$work/tree/init"
else
    (cd "$recipe/room-test" && CGO_ENABLED=0 go build -trimpath -o "$work/tree/init" .)
fi
xz -dc "$work"/kernel/lib/modules/*/kernel/drivers/block/virtio_blk.ko.xz > "$work/tree/modules/virtio_blk.ko"
cp "$program" "$work/tree/test"
printf '%s\n' -test.v -test.timeout=10m "-test.run=^($(echo $tests | tr ' ' '|'))\$" > "$work/tree/arguments"
(cd "$work/tree" && find . | cpio -o -H newc --quiet) | gzip -1 > "$work/initrd"
truncate -s 4G "$work/scratch"
mkfs.ext4 -q -L ur-scratch "$work/scratch"
timeout "${ROOM_TEST_SECONDS:-600}" qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 4096 -nographic -no-reboot -nic none \
    -kernel "$work"/kernel/boot/vmlinuz-* -initrd "$work/initrd" -append 'console=ttyS0 quiet panic=-1 systemd.getty_auto=0' \
    -drive "file=$image,format=raw,if=virtio,snapshot=on" -drive "file=$work/scratch,format=raw,if=virtio" < /dev/null | tr -d '\r' | tee "$work/console"
for name in $tests; do
    if ! grep -q "^--- PASS: $name " "$work/console"; then
        echo "$name did not pass in the room" >&2
        exit 1
    fi
done
