#!/bin/sh
set -eu

role=$1
root=$2
case "$role" in guest|container) ;; *) exit 2 ;; esac
test -d "$root" || exit 2
units="$root/etc/systemd/system"

refuse() {
    echo "enclave $role image: $1" >&2
    exit 1
}

# A high-priority mask also covers instances of a masked template.
unit_masked() {
    local_name=$1
    if test -L "$units/$local_name" && test "$(readlink "$units/$local_name")" = /dev/null; then
        return 0
    fi
    case "$local_name" in
        *@*.service)
            template="${local_name%%@*}@.service"
            test -L "$units/$template" && test "$(readlink "$units/$template")" = /dev/null
            ;;
        *) return 1 ;;
    esac
}

# Check enabled unit links in the staged root. Vendor units can enable dependencies without a link in /etc.
check_unit() {
    case "$1" in
        ur-enclave-boot.service) test "$role" = guest || refuse "$1 enabled in the container" ;;
        systemd-journald.service|systemd-journald-flush.service|systemd-journal-catalog-update.service|\
        systemd-udevd.service|systemd-udev-trigger.service|systemd-udev-load-credentials.service|\
        systemd-udev-settle.service|systemd-remount-fs.service|systemd-modules-load.service|\
        systemd-sysctl.service|systemd-tmpfiles-setup.service|systemd-tmpfiles-setup-dev.service|\
        systemd-tmpfiles-setup-dev-early.service|systemd-tmpfiles-clean.service|systemd-tmpfiles-clean.timer|\
        systemd-binfmt.service|systemd-machine-id-commit.service|systemd-random-seed.service|\
        systemd-update-utmp.service|systemd-update-utmp-runlevel.service|systemd-update-done.service|\
        systemd-pstore.service|systemd-hwdb-update.service|systemd-machined.service|dbus.service|\
        systemd-journald.socket|systemd-journald-dev-log.socket|systemd-journald-audit.socket|\
        systemd-udevd-control.socket|systemd-udevd-kernel.socket|dbus.socket)
            ;;
        basic.target|cryptsetup.target|integritysetup.target|local-fs.target|multi-user.target|paths.target|\
        remote-fs.target|slices.target|sockets.target|sysinit.target|timers.target|veritysetup.target)
            ;;
        *.service|*.socket|*.timer|*.path|*.automount|*.target) refuse "$1 is outside the enabled unit policy" ;;
    esac
}

# The allowed socket units use Unix or kernel netlink endpoints. Validate their installed files and drop-ins.
check_socket_endpoints() {
    socket_name=$1
    file=$2
    listeners=$(sed -n 's/^[[:space:]]*\(Listen[^=]*=.*\)$/\1/p' "$file") || refuse "cannot read $file"
    while IFS= read -r endpoint; do
        case "$socket_name:$endpoint" in
            *:) ;;
            systemd-journald.socket:ListenStream=/run/systemd/journal/stdout|\
            systemd-journald.socket:ListenDatagram=/run/systemd/journal/socket|\
            systemd-journald-dev-log.socket:ListenDatagram=/run/systemd/journal/dev-log|\
            systemd-journald-audit.socket:ListenNetlink='audit 1'|\
            systemd-udevd-control.socket:ListenSequentialPacket=/run/udev/control|\
            systemd-udevd-kernel.socket:ListenNetlink='kobject-uevent 1'|\
            dbus.socket:ListenStream=/run/dbus/system_bus_socket)
                ;;
            *) refuse "$socket_name declares a listener outside the staged unit policy" ;;
        esac
    done <<LISTENERS
$listeners
LISTENERS
}

for directory in "$units" "$root/run/systemd/system" "$root/usr/local/lib/systemd/system" \
    "$root/usr/lib/systemd/system" "$root/lib/systemd/system"
do
    test -d "$directory" || continue
    for activation in "$directory"/*.wants "$directory"/*.requires "$directory"/*.upholds; do
        test -d "$activation" || continue
        for enabled in "$activation"/*; do
            test -e "$enabled" || test -L "$enabled" || continue
            name=${enabled##*/}
            unit_masked "$name" && continue
            if test -L "$enabled"; then
                target=$(readlink "$enabled")
                case "$target" in
                    "../$name"|"/etc/systemd/system/$name"|"/usr/lib/systemd/system/$name"|"/lib/systemd/system/$name") ;;
                    *) refuse "activation alias $name names a different unit" ;;
                esac
            fi
            check_unit "$name"
        done
    done
    # Keep the socket policy even when no activation symlink is present, since a unit may start it directly.
    for socket in "$directory"/*.socket; do
        test -e "$socket" || test -L "$socket" || continue
        name=${socket##*/}
        unit_masked "$name" && continue
        check_unit "$name"
        if test -f "$socket"; then
            check_socket_endpoints "$name" "$socket"
        fi
    done
    for dropins in "$directory"/*.socket.d; do
        test -d "$dropins" || continue
        name=${dropins##*/}
        name=${name%.d}
        unit_masked "$name" && continue
        check_unit "$name"
        for dropin in "$dropins"/*.conf; do
            test -f "$dropin" || continue
            check_socket_endpoints "$name" "$dropin"
        done
    done
    test ! -d "$directory/ur-enclave-boot.service.d" || refuse "the measured boot service has overrides"
done

if test "$role" = guest; then
    boot="$units/ur-enclave-boot.service"
    early="$root/usr/lib/dracut/modules.d/32ur-enclave-firewall"
    marker=/run/initramfs/ur-enclave-firewall.ready
    test -f "$boot" && test -x "$early/module-setup.sh" && test -x "$early/early-firewall.sh" ||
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
    actual_start=$(sed -n '/^ExecStart/p' "$boot")
    test "$actual_start" = "$expected_start" || refuse "boot must check the early firewall before mounting launch input and running ur"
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
