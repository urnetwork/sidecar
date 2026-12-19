#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Render the service selected by the pinned build. Never inspect the VM.
set -eu
test "$#" = 2 || exit 2
recipe=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$1:$2" in
    debian:broker|ubuntu:broker) cat "$recipe/ur-enclave-boot.service" ;;
    debian:cloud:gcp|ubuntu:cloud:aws)
        # systemd must not recursively clean a mounted store on exit.
        sed -e 's/^RuntimeDirectoryMode=0700$/RuntimeDirectoryMode=0700\
RuntimeDirectoryPreserve=yes/' \
            -e '/^ExecStartPre=.*\/launch$/d' \
            -e '/^ExecStopPost=.*\/launch$/d' \
            -e "s|^ExecStart=/usr/bin/ur enclave boot$|ExecStart=/usr/bin/ur enclave boot --launch=$2|" \
            "$recipe/ur-enclave-boot.service"
        ;;
    *) echo 'invalid measured cloud and distribution' >&2; exit 2 ;;
esac
