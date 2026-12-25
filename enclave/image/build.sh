#!/bin/sh
set -eu

if test "$#" -ne 3 && test "$#" -ne 4 && test "$#" -ne 5; then
    echo 'usage: build.sh ABSOLUTE_INPUT_DIRECTORY ABSOLUTE_OUTPUT_DIRECTORY IMAGE_VERSION [debian|ubuntu [cloud:gcp|cloud:aws]]' >&2
    exit 2
fi
case "$1:$2" in
    /*:/*) ;;
    *) echo 'use absolute input and output directories' >&2; exit 2 ;;
esac
case "$3" in
    ''|*[!0-9A-Za-z._+-]*) echo 'invalid image version' >&2; exit 2 ;;
esac

input=$1
output=$2
version=$3
recipe=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Debian 13 by default. AWS lists no Debian release for SEV-SNP, so its enclave image is the same recipe on
# Ubuntu 24.04 LTS (DESIGN-COMPUTE.md §11.5, D-ENC-22): ubuntu/ holds that distribution's mkosi.conf for
# each role and its snapshot. Every other file is this recipe's own.
snapshot="$recipe/snapshot.conf"
configs="$recipe"
distribution=${4:-debian}
case "$distribution" in
    debian) ;;
    ubuntu)
        snapshot="$recipe/ubuntu/snapshot.conf"
        configs="$recipe/ubuntu"
        ;;
    *) echo 'the distribution is debian or ubuntu' >&2; exit 2 ;;
esac
launch=broker
if test "$#" -eq 5; then
    case "$4:$5" in
        debian:cloud:gcp|ubuntu:cloud:aws) launch=$5 ;;
        *) echo 'invalid measured cloud and distribution' >&2; exit 2 ;;
    esac
fi
export LC_ALL=C
# The pinned snapshot's timestamp, shared with mkosi.
SOURCE_DATE_EPOCH=$(sed -n 's/^Environment=SOURCE_DATE_EPOCH=//p' "$snapshot")
case "$SOURCE_DATE_EPOCH" in
    ''|*[!0-9]*) echo 'missing snapshot build epoch' >&2; exit 1 ;;
esac
export SOURCE_DATE_EPOCH

work=$(mktemp -d)
publish=
publish_root=
cleanup() {
    rm -rf "$work"
    if test -n "$publish_root"; then
        rm -f "$publish_root"
    fi
    if test -n "$publish"; then
        rm -f "$publish"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Take private copies before checking hashes, and use those bytes for every later build input.
staged="$work/inputs"
mkdir -m 0700 "$staged"
cp "$input/artifacts.sha256" "$staged/artifacts.sha256"
for artifact in ur rust-toolchain.tar jj.tar.gz template-tools.tar linux-image-ur-enclave.deb guest.packages.lock container.packages.lock; do
    cp "$input/$artifact" "$staged/$artifact"
    test -s "$staged/$artifact"
    if ! awk -v name="$artifact" 'length($1) == 64 && $1 ~ /^[[:xdigit:]]+$/ && substr($0, 67) == name { count++ } END { exit count != 1 }' "$staged/artifacts.sha256"; then
        echo "missing digest for $artifact" >&2
        exit 1
    fi
done
test "$(wc -l < "$staged/artifacts.sha256")" -eq 7
chmod 0400 "$staged"/*
(cd "$staged" && sha256sum --check --strict artifacts.sha256)
# jj's own release archive, held to this recipe's pin whatever the input directory says of it.
printf '%s  jj.tar.gz\n' "$(sed -n 's/^sha256=//p' "$recipe/jj.lock")" > "$work/jj.sha256"
(cd "$staged" && sha256sum --check --strict "$work/jj.sha256")

# Validate the entire exact-version closure and require every named package to be in it.
for role in container guest; do
    profile="$work/$role"
    mkdir -p "$profile/mkosi.pkgmngr/etc/apt/apt.conf.d" "$profile/mkosi.extra"
    cp "$staged/$role.packages.lock" "$profile/packages.lock"
    cp "$recipe/mkosi.finalize" "$profile/mkosi.finalize"
    cp "$recipe/verify-staged-image.sh" "$profile/verify-staged-image.sh"
    cp "$recipe/verify-staged-units.py" "$profile/verify-staged-units.py"
    sort -cu "$profile/packages.lock"
    if grep -vqE '^[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?=[0-9][0-9A-Za-z+.:~_-]*$' "$profile/packages.lock"; then
        echo "an unlocked package in $role" >&2
        exit 1
    fi
    if grep -Eq '^(openssh-server|dropbear|dropbear-bin|cloud-init|qemu-guest-agent|waagent)(:[a-z0-9-]+)?=' "$profile/packages.lock"; then
        echo "an access or provisioning service was locked into $role" >&2
        exit 1
    fi
    # packages.debian: what Debian has in a package of its own and Ubuntu in one of the common list
    for package in $(cat "$recipe/$role/packages"; cat "$recipe/$role/packages.$distribution" 2>/dev/null); do
        if ! grep -Eq "^${package}(:amd64)?=" "$profile/packages.lock"; then
            echo "no $role version for $package" >&2
            exit 1
        fi
    done
    # Snapshot Release files can be old. APT still verifies their signatures and package hashes.
    echo 'Acquire::Check-Valid-Until "false";' > "$profile/mkosi.pkgmngr/etc/apt/apt.conf.d/99snapshot"
    # mkosi adds the distribution's live updates, security and debug archives to the snapshot. No package comes from them.
    mkdir -p "$profile/mkosi.pkgmngr/etc/apt/preferences.d"
    printf 'Package: *\nPin: release n=%s\nPin-Priority: -1\n\n' '*-updates' '*-security' '*-debug' > "$profile/mkosi.pkgmngr/etc/apt/preferences.d/snapshot"
    # What a package enables at its installation is off again. mkosi.finalize masks what the vendor's folders start by themselves.
    mkdir -p "$profile/mkosi.extra/etc/systemd/system-preset"
    echo 'disable *' > "$profile/mkosi.extra/etc/systemd/system-preset/00-ur-enclave.preset"
    cat "$configs/$role/mkosi.conf" "$snapshot" > "$profile/mkosi.conf"
    {
        echo '[Output]'
        printf 'ImageVersion=%s\n' "$version"
        echo '[Content]'
        printf 'Packages=%s\n' "$(paste -sd , "$profile/packages.lock")"
    } >> "$profile/mkosi.conf"
done

container="$work/container/mkosi.extra"
mkdir -p "$container/opt/rust-toolchain" "$container/usr/local/bin"
tar --extract --file "$staged/rust-toolchain.tar" --directory "$container/opt/rust-toolchain" --no-same-owner
for tool in cargo rustc rustdoc; do
    test -x "$container/opt/rust-toolchain/bin/$tool"
    ln -s "/opt/rust-toolchain/bin/$tool" "$container/usr/local/bin/$tool"
done
# Stock jj beside the system git (DESIGN-THIRD-PASS.md 52.3): its archive's one program, and its license.
mkdir -p "$container/usr/share/doc/jj"
tar --extract --gzip --to-stdout --file "$staged/jj.tar.gz" ./jj > "$container/usr/local/bin/jj"
tar --extract --gzip --to-stdout --file "$staged/jj.tar.gz" ./LICENSE > "$container/usr/share/doc/jj/LICENSE"
test -s "$container/usr/local/bin/jj"
test -s "$container/usr/share/doc/jj/LICENSE"
chmod 0755 "$container/usr/local/bin/jj"
chmod 0644 "$container/usr/share/doc/jj/LICENSE"
(cd "$work/container" && mkosi build)

guest="$work/guest/mkosi.extra"
root="$work/container/ur-enclave-container"
test -d "$root"
mkdir -p "$guest/usr/lib/ur/container" "$guest/var/lib/ur/scratch" "$work/guest/mkosi.packages"
cp -a "$root" "$guest/usr/lib/ur/container/rootfs"
cp "$staged/linux-image-ur-enclave.deb" "$work/guest/mkosi.packages/"
cp -a "$recipe/guest/repart" "$work/guest/mkosi.repart"
cp "$recipe/kernel.config" "$work/guest/kernel.config"
cp "$recipe/verify-built-uki.py" "$work/guest/verify-built-uki.py"
sh "$recipe/boot-unit.sh" "$distribution" "$launch" > "$work/guest/ur-enclave-boot.service"
if test "$launch" != broker; then
    printf '%s\n' "$launch" > "$work/guest/cloud-launch"
fi
install -D -m 0755 "$staged/ur" "$guest/usr/bin/ur"
install -D -m 0644 "$work/guest/ur-enclave-boot.service" "$guest/etc/systemd/system/ur-enclave-boot.service"
# The image's marker, by which ur update names the cloud wizard's planned move as this ur's way to update
# (DESIGN-SECOND-PASS.md entry 17, CO-105).
mkdir -p "$guest/etc/ur"
printf 'ur-enclave %s %s\n' "$version" "$distribution" > "$guest/etc/ur/image"
chmod 0644 "$guest/etc/ur/image"
install -D -m 0644 "$recipe/../container/90-ur-enclave-container.conf" "$guest/etc/sysctl.d/90-ur-enclave-container.conf"
for name in ur-agents.nspawn ur-edit.nspawn; do
    install -D -m 0644 "$recipe/../container/$name" "$guest/etc/systemd/nspawn/$name"
done
install -D -m 0644 "$recipe/../container/seccomp.json" "$guest/usr/lib/ur/container/seccomp.json"
# The check tools of program templates (DESIGN-COMPUTE.md 41.8), one tar each beside the daemon and outside the agents'
# container, held to the pins that this commit's ur carries. Only the broker's guests run templates.
if test "$launch" = broker; then
    tools="$guest/usr/lib/ur/template-tools"
    mkdir -p "$tools"
    tar --extract --file "$staged/template-tools.tar" --directory "$tools" --no-same-owner --no-same-permissions
    (cd "$tools" && sha256sum --check --strict "$recipe/template-tools/tools.sha256")
    test "$(find "$tools" -mindepth 1 | wc -l)" -eq "$(wc -l < "$recipe/template-tools/tools.sha256")"
fi
dracut="$guest/usr/lib/dracut/modules.d/32ur-enclave-firewall"
install -D -m 0755 "$recipe/dracut/module-setup.sh" "$dracut/module-setup.sh"
install -D -m 0755 "$recipe/dracut/early-firewall.sh" "$dracut/early-firewall.sh"
install -D -m 0644 "$recipe/dracut/early-firewall.nft" "$dracut/early-firewall.nft"
install -D -m 0644 "$recipe/dracut/ur-enclave.conf" "$guest/etc/dracut.conf.d/90-ur-enclave.conf"
(cd "$work/guest" && mkosi build)

mkdir -p "$output"
publish=$(mktemp "$output/.ur-enclave.raw.XXXXXX")
install -m 0644 "$work/guest/ur-enclave.raw" "$publish"
publish_root=$(mktemp "$output/.ur-enclave.roothash.XXXXXX")
python3 "$recipe/verify-built-uki.py" "$publish" "$recipe" "$work/guest/ur-enclave-boot-reference.json" > "$publish_root"
mv -fT -- "$publish_root" "$output/ur-enclave.roothash"
publish_root=
mv -fT -- "$publish" "$output/ur-enclave.raw"
publish=
