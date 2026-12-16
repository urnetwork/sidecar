#!/bin/sh

check() {
    require_binaries /usr/sbin/nft
}

depends() {
    echo base
}

install() {
    inst_multiple /usr/sbin/nft
    inst_simple "$moddir/early-firewall.nft" /etc/ur-enclave-early-firewall.nft
    inst_hook cmdline 00 "$moddir/early-firewall.sh"
}
