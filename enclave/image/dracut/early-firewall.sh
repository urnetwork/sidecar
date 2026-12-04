#!/bin/sh

# Dracut sources cmdline hooks before udev and DHCP. Its measured command line powers off on emergency.
if ! /usr/sbin/nft -f /etc/ur-enclave-early-firewall.nft; then
    die 'The enclave early firewall could not be installed'
    exit 1
fi
if ! /usr/sbin/nft list table inet ur_enclave >/dev/null; then
    die 'The enclave early firewall could not be read back'
    exit 1
fi
if ! touch /run/initramfs/ur-enclave-firewall.ready; then
    die 'The enclave early firewall could not be recorded'
    exit 1
fi
