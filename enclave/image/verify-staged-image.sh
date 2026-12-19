#!/bin/sh
set -eu

role=$1
root=$2
case "$role" in guest|container) ;; *) exit 2 ;; esac
test -d "$root" || exit 2
units="$root/etc/systemd/system"
recipe=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

refuse() {
    echo "enclave $role image: $1" >&2
    exit 1
}

python3 "$recipe/verify-staged-units.py" "$role" "$root"

if test "$role" = guest; then
    boot="$units/ur-enclave-boot.service"
    early="$root/usr/lib/dracut/modules.d/32ur-enclave-firewall"
    marker=/run/initramfs/ur-enclave-firewall.ready
    test -f "$boot" && test ! -L "$boot" && test -x "$early/module-setup.sh" && test -x "$early/early-firewall.sh" ||
        refuse "the early firewall and measured boot must be in the staged root"
    test "$(readlink "$units/multi-user.target.wants/ur-enclave-boot.service")" = ../ur-enclave-boot.service ||
        refuse "the measured boot unit is not enabled"
    grep -Fqx 'add_dracutmodules+=" ur-enclave-firewall "' "$root/etc/dracut.conf.d/90-ur-enclave.conf" ||
        refuse "the early firewall module is not required"
    grep -Fq 'inst_hook cmdline 00 ' "$early/module-setup.sh" || refuse "the early firewall must precede network setup"
    grep -Fq "$marker" "$early/early-firewall.sh" &&
        grep -Fq '/usr/sbin/nft -f /etc/ur-enclave-early-firewall.nft' "$early/early-firewall.sh" &&
        grep -Fq 'die ' "$early/early-firewall.sh" || refuse "the early firewall hook must require a successful installation"
    expected_start='ExecStartPre=/usr/bin/test -f /run/initramfs/ur-enclave-firewall.ready
ExecStartPre=/usr/sbin/nft list table inet ur_enclave
ExecStartPre=/usr/bin/install -d -m 0700 /run/ur-enclave/launch
ExecStartPre=/usr/bin/mount -o ro,nodev,nosuid,noexec /dev/disk/by-label/ur-launch /run/ur-enclave/launch
ExecStart=/usr/bin/ur enclave boot'
    if test -e "$recipe/cloud-launch"; then
        test -f "$recipe/cloud-launch" && test ! -L "$recipe/cloud-launch" || refuse "invalid measured cloud"
        launch=$(cat "$recipe/cloud-launch")
        case "$launch" in
            cloud:gcp|cloud:aws) ;;
            *) refuse "invalid measured cloud" ;;
        esac
        expected_start="ExecStartPre=/usr/bin/test -f /run/initramfs/ur-enclave-firewall.ready
ExecStartPre=/usr/sbin/nft list table inet ur_enclave
ExecStart=/usr/bin/ur enclave boot --launch=$launch"
        grep -Fxq 'RuntimeDirectoryPreserve=yes' "$boot" || refuse "the mounted store requires a persistent runtime directory"
        if grep -Eq '^ExecStop|/ur-enclave/launch' "$boot"; then refuse "broker launch in a measured cloud image"; fi
    fi
    actual_start=$(sed -n '/^ExecStart/p' "$boot")
    test "$actual_start" = "$expected_start" || refuse "boot must check the early firewall before the selected launch and ur"
    cmp -s "$recipe/ur-enclave-boot.service" "$boot" || refuse "the measured boot service differs from the recipe"
    # The approved early rule set admits only loopback and DHCPv4.
    expected='table inet ur_enclave {
chain input {
type filter hook input priority filter; policy drop;
iifname "lo" accept
ip protocol udp udp sport 67 udp dport 68 accept
}
chain forward {
type filter hook forward priority filter; policy drop;
}
chain output {
type filter hook output priority filter; policy drop;
oifname "lo" accept
ip protocol udp udp sport 68 udp dport 67 accept
}
}'
    actual=$(sed -e 's/^[[:space:]]*//' -e '/^$/d' "$early/early-firewall.nft") ||
        refuse "the early packet filter is missing"
    test "$actual" = "$expected" || refuse "the early packet filter differs from the closed bootstrap policy"
fi
