#!/bin/sh
# Tries ur's tunnel helper on a real Mac, for what no test without root can show (INTEGRATION.md, TUN-11):
#
#   1  the helper opens a tunnel as root and hands it to a program that runs as you
#   2  that program, without root, reads a packet from the tunnel and writes one back
#   3  when it ends, no route, name or interface is left
#
# Run it as yourself, in this folder's repository: sh cli/ur-tun-helper/try-on-a-mac.sh
# sudo asks for your password once. The tunnel carries one test range, 100.127.255.0/24, for a few seconds, and none of
# your other traffic. Nothing stays installed: the helper runs under a name of this test's own, and the last step, which
# also runs when you press Ctrl-C, takes everything off again. After a crash in the middle, the same script with the
# word undo behind it does that alone.
set -eu
[ "$(uname)" = Darwin ] || { echo "This is for a Mac."; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Run it as yourself. It asks sudo for the steps that need root."; exit 1; }
top=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d /tmp/ur-tun-try.XXXXXX)
uid=$(id -u)
label=network.ur.tun-helper-try.$uid
program=/Library/PrivilegedHelperTools/$label
unit=/Library/LaunchDaemons/$label.plist
socket=/var/run/$label.sock
log=/var/log/$label.log
# the helper makes this folder for its file of a name, where a Mac has none yet
resolver=there
[ -d /etc/resolver ] || resolver=new

undo() {
	trap - EXIT INT TERM
	echo
	echo "Undoing: the unit, the program, the log and this run's folder"
	sudo launchctl bootout "system/$label" 2>/dev/null || true
	sudo rm -f "$unit" "$program" "$log" "$socket"
	[ "$resolver" = there ] || sudo rmdir /etc/resolver 2>/dev/null || true
	rm -rf "$work"
	left=$(ls /Library/PrivilegedHelperTools /Library/LaunchDaemons /var/run /etc/resolver 2>/dev/null | grep -c 'tun-helper-try\|^network.ur.tun-helper\.[0-9]*\.[0-9]*$' || true)
	echo "Files left: $left"
}

if [ "${1:-}" = undo ]; then
	undo
	exit
fi

echo "Building the helper and the program that tries it, as you"
cd "$top/cli"
CGO_ENABLED=0 GOFLAGS=-mod=mod go build -o "$work/helper" ./ur-tun-helper
CGO_ENABLED=0 GOFLAGS=-mod=mod go build -o "$work/try" ./ur-tun-helper/try
cat > "$work/unit" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$program</string><string>$uid</string></array>
<key>Sockets</key><dict><key>Listeners</key><dict>
<key>SockPathName</key><string>$socket</string>
<key>SockPathOwner</key><integer>$uid</integer>
<key>SockPathMode</key><integer>384</integer>
</dict></dict>
<key>inetdCompatibility</key><dict><key>Wait</key><false/><key>Instances</key><integer>8</integer></dict>
<key>StandardErrorPath</key><string>$log</string>
</dict></plist>
PLIST
netstat -rn > "$work/routes-before"

echo
echo "Installing the helper for this test alone. sudo asks for your password now"
trap undo EXIT
trap 'undo; exit 1' INT TERM
sudo mkdir -p /Library/PrivilegedHelperTools
sudo tee "$program" < "$work/helper" > /dev/null
sudo chmod 755 "$program"
sudo tee "$unit" < "$work/unit" > /dev/null
sudo launchctl bootstrap system "$unit"

echo
"$work/try" "$socket" && result=passed || result=FAILED

echo
echo "The helper's log:"
cat "$log" 2>/dev/null || echo "  none"
netstat -rn > "$work/routes-after"
if grep -q '100\.127\.255\|utun.*100\.127' "$work/routes-after"; then
	echo "A route of the test is LEFT"
	result=FAILED
fi
undo
echo
echo "It $result. Please send back everything above."
[ "$result" = passed ]
