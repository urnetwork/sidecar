#!/bin/sh
# Tries ur's tunnel helper on a real Mac, for what no test without root can show (INTEGRATION.md, TUN-11):
#
#   1  the helper opens a tunnel as root for a program that runs as you, and all of it is gone afterwards
#   2  one that ur installed doesn't hear a program that URnetwork didn't sign
#   3  it takes the Mac's internet traffic, with the ways round it, and gives it back
#   4  another account gets nothing of yours; and whichever side is killed, all of it goes
#   5  this checkout's own ur installs the helper, sees it, and removes it
#   6  if you say yes: Wi-Fi goes off and on, and the Mac sleeps, while the tunnel is up
#
# Run it as yourself, from any folder: sh cli/ur-tun-helper/try-on-a-mac.sh
# sudo asks for your password once. In 3 and 4 the Mac's internet traffic goes into the tunnel for a few seconds each
# time. Every program that takes it lets it go by itself after 20 seconds, whatever happens, and the helper then takes
# all of it off. Nothing stays installed: 1 to 4 and 6 run under a name of this test's own, and the last step, which also
# runs when you press Ctrl-C, takes everything off again. After a crash in the middle, the same script with the word undo
# behind it does that alone.
set -eu
[ "$(uname)" = Darwin ] || { echo "This is for a Mac."; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Run it as yourself. It asks sudo for the steps that need root."; exit 1; }
top=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d /tmp/ur-tun-try.XXXXXX)
uid=$(id -u)
# an account every Mac has, for its web server, that nobody signs in to
other=_www
name=network.ur.tun-helper-try
program=/Library/PrivilegedHelperTools/$name
units=/Library/LaunchDaemons
real=$units/network.ur.tun-helper.$uid.plist
installed=no
keeper=
result=passed
# the helper makes this folder for its file of a name, where a Mac has none yet
resolver=there
[ -d /etc/resolver ] || resolver=new

# Says what it does, and does it as root.
root() {
	echo "  as root: $*" >&2
	sudo "$@"
}

ask() {
	printf '%s [y/N] ' "$1"
	read -r answer || return 1
	case "$answer" in y | Y | yes) return 0 ;; *) return 1 ;; esac
}

no() {
	echo "  NO   $1"
	result=FAILED
}

# What the tunnel put on this Mac: its routes, its file of a name, and the way round it.
on() {
	netstat -rn -f inet | grep -E '^(100\.127\.255|1\.1\.1\.1 |0/1 |128\.0/1 )' || true
	ls /etc/resolver 2>/dev/null | grep '^ur-tun-helper-try' || true
}

# Waits until nothing of the tunnel is on, or says what is.
gone() {
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		[ -n "$(on)" ] || { echo "  yes  $1"; return; }
		sleep 0.5
	done
	no "$1: this is still there: $(on)"
}

# unit <its last part> <account's number> [own-build]
unit() {
	label=$name.$1
	cat > "$work/$1" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$program</string><string>$2</string>${3:+<string>$3</string>}</array>
<key>Sockets</key><dict><key>Listeners</key><dict>
<key>SockPathName</key><string>/var/run/$label.sock</string>
<key>SockPathOwner</key><integer>$2</integer>
<key>SockPathMode</key><integer>384</integer>
</dict></dict>
<key>inetdCompatibility</key><dict><key>Wait</key><false/><key>Instances</key><integer>8</integer></dict>
<key>StandardErrorPath</key><string>/var/log/$name.log</string>
</dict></plist>
PLIST
	root tee "$units/$label.plist" < "$work/$1" > /dev/null
	root launchctl bootstrap system "$units/$label.plist"
}

undo() {
	trap - EXIT INT TERM
	[ -z "$keeper" ] || { kill "$keeper" && wait "$keeper"; } 2>/dev/null || true
	echo
	echo "Undoing: the units, the program, the log and this run's folder"
	for part in mine signed other; do
		[ ! -e "$units/$name.$part.plist" ] || root launchctl bootout "system/$name.$part" 2>&1 || true
		root rm -f "$units/$name.$part.plist" "/var/run/$name.$part.sock"
	done
	root rm -f "$program" "/var/log/$name.log"
	if [ "$installed" = yes ] && [ -e "$real" ]; then "$work/ur" tun helper remove --yes || true; fi
	[ "$resolver" = there ] || root rmdir /etc/resolver 2>/dev/null || true
	rm -rf "$work"
	left=$(ls /Library/PrivilegedHelperTools $units /var/run /etc/resolver 2>/dev/null | grep -c 'tun-helper-try\|^network.ur.tun-helper\.[0-9]*\.[0-9]*$' || true)
	echo "Files left: $left. Routes and names left: $(on | grep -c . || true)"
}

if [ "${1:-}" = undo ]; then
	undo
	[ ! -e "$real" ] || echo "ur tun's helper itself is installed too. ur tun helper remove takes it away"
	exit
fi

echo "Building the helper, the program that tries it and ur, as you. ur takes some minutes the first time"
cd "$top/cli"
export CGO_ENABLED=0 GOFLAGS=-mod=mod
go build -o "$work/ur-tun-helper" ./ur-tun-helper
go build -o "$work/try" ./ur-tun-helper/try
go build -gcflags='-N -l' -o "$work/ur" ./ur
chmod 755 "$work"

echo
echo "Installing the helper under this test's own name. sudo asks for your password now"
trap 'result=FAILED; undo' EXIT
trap 'undo; exit 1' INT TERM
root mkdir -p /Library/PrivilegedHelperTools
root tee "$program" < "$work/ur-tun-helper" > /dev/null
root chmod 755 "$program"
# so that sudo doesn't ask again while you read
while sleep 60; do sudo -n -v 2>/dev/null || exit 0; done &
keeper=$!
unit mine "$uid" own-build
unit signed "$uid"
unit other "$(id -u $other)" own-build
mine=/var/run/$name.mine.sock

echo
echo "1  A tunnel for a test range, 100.127.255.0/24"
"$work/try" tunnel "$mine" || result=FAILED

echo
echo "2  Who is heard"
"$work/try" refused "/var/run/$name.signed.sock" || result=FAILED

echo
echo "3  The Mac's internet traffic goes into the tunnel now, for a few seconds"
"$work/try" internet "$mine" || result=FAILED
gone "all of it is off"

echo
echo "4  Again, for a few seconds each: another account, and either side killed"
hold() {
	"$work/try" hold "$mine" > "$work/held" 2>&1 &
	holder=$!
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if grep -q '^holding' "$work/held"; then return 0; fi
		sleep 0.5
	done
	no "the tunnel to be killed didn't come up: $(cat "$work/held")"
	return 1
}
if hold; then
	echo "  as $other: try other"
	sudo -u $other "$work/try" other "/var/run/$name.other.sock" "$mine" || result=FAILED
	kill -9 $holder
	wait $holder 2>/dev/null || true
	gone "the program that had the tunnel was killed, and the helper took everything off"
fi
if hold; then
	root pkill -9 -f "^$program $uid own-build" || no "no helper to kill"
	wait $holder 2>/dev/null || no "the program didn't see the helper's end: $(cat "$work/held")"
	if netstat -rn -f inet | grep -qE '^(0/1|128\.0/1) '; then no "the internet traffic still goes into the tunnel"; else
		echo "  yes  the helper was killed, and the Mac had its internet back at once"
	fi
	echo "       what it couldn't take off: $(on | tr -s ' ' | tr '\n' ';')"
	"$work/try" clear "$mine" || result=FAILED
	gone "the next helper took that off"
fi

echo
if [ -e "$real" ]; then
	echo "5  Left out: ur tun's helper is installed on this Mac already"
else
	echo "5  This checkout's ur installs its helper. It asks as it will ask people: answer y"
	installed=yes
	"$work/ur" tun helper install || result=FAILED
	"$work/ur" tun helper | tee "$work/said"
	if grep -q 'is installed and works$' "$work/said"; then echo "  yes  it is installed and answers"; else no "it isn't installed, or doesn't answer"; fi
	"$work/ur" doctor --dry-run 2>&1 | grep "tun's helper" || no "ur doctor doesn't name it"
	"$work/ur" tun helper remove --yes || result=FAILED
	if [ -e "$real" ] || [ -e /Library/PrivilegedHelperTools/network.ur.tun-helper ]; then no "something of it is left"; else
		echo "  yes  ur removed it whole"
		installed=no
	fi
fi

echo
echo "6  Two parts that stop the internet for longer, each only if you say yes"
if ask "   The network goes and comes back: you turn Wi-Fi off and on, or pull the cable. Try it?"; then
	echo "   Now: turn the network off, wait 5 seconds, turn it on, and press Enter once it is back"
	"$work/try" again "$mine" || result=FAILED
	gone "all of it is off"
fi
if ask "   The Mac sleeps for about 30 seconds and wakes by itself. Everything on it stops meanwhile. Try it?"; then
	{
		root pmset relative wake 40 >&2
		pmset sleepnow >&2
		# this stands still while the Mac sleeps
		sleep 20
		echo
	} | "$work/try" again "$mine" || result=FAILED
	gone "all of it is off"
fi

echo
echo "The helper's log, which has no address, name or interface in it:"
cat "/var/log/$name.log" 2>/dev/null || echo "  none"
undo
echo
echo "It $result. Please send back everything above."
[ "$result" = passed ]
