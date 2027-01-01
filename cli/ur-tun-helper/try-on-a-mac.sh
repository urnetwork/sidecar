#!/bin/sh
# Tries ur's tunnel helper on a real Mac, for what no test without root can show (INTEGRATION.md, TUN-11):
#
#   1  what macOS itself takes and refuses, each route by itself, and where its sockets go then: the helper's own calls,
#      run by root
#   2  the helper takes the Mac's internet traffic, IPv6 too, with the ways round it, and gives it back
#   3  another account gets nothing of yours; and whichever side is killed, all of it goes
#   4  if you say yes: the network goes and comes back while the tunnel is up, and nothing leaves beside it meanwhile
#   5  if you say yes: the Mac sleeps while the tunnel is up
#   6  a small tunnel, and all of it is gone afterwards; one that ur installed doesn't hear another program; and this
#      checkout's own ur installs its helper, sees it, and removes it
#
# Run it as yourself, from any folder: sh cli/ur-tun-helper/try-on-a-mac.sh
# With the word internet behind it, it asks nothing but the password and does 2 alone, with what 2 needs of 1.
# It asks what to leave out first, and then sudo asks for your password once. In 1 to 5 the Mac's internet traffic goes
# into the tunnel for a few seconds at a time. Every program that takes it lets it go by itself, whatever happens, and the
# helper then takes all of it off. Nothing stays installed: the helper runs under a name of this test's own, and the last
# step, which also runs when you press Ctrl-C, takes everything off again. After a crash in the middle, the same script
# with the word undo behind it does that alone.
set -eu
# the system's own programs, and Go by its folder: no other runs as root, or gets the password
go=$(go env GOROOT 2> /dev/null || true)
PATH=/usr/bin:/bin:/usr/sbin:/sbin${go:+:$go/bin}
export PATH
case "${1:-}" in "" | internet | undo) ;; *) echo "It takes internet, undo or nothing."; exit 2 ;; esac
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
passed=
failed=
left_out=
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

# A part of the test, by its number and what it shows.
begin() {
	part="$1  $2"
	bad=no
	echo
	echo "$part"
}

no() {
	echo "  NO   $1"
	bad=yes
}

finish() {
	if [ "$bad" = no ]; then passed="$passed
  $part"; else failed="$failed
  $part"; fi
}

leave_out() {
	left_out="$left_out
  $1"
}

summary() {
	echo
	[ -z "$passed" ] || echo "Passed:$passed"
	[ -z "$failed" ] || echo "Didn't pass:$failed"
	[ -z "$left_out" ] || echo "Left out:$left_out"
	echo
	echo "${1:-}Please send back everything above."
}

# The routes and the file of a name that a tunnel of this test's puts on this Mac. One with a W is macOS's own note of a
# way it took lately.
found() {
	netstat -rn -f inet | awk '$3 !~ /W/' | grep -E '^(100\.127\.25[45]|1\.1\.1\.1 |0/1 |1 |2/7 |4/6 |8/5 |16/4 |32/3 |64/2 |128\.0/1 )' || true
	netstat -rn -f inet6 | awk '$3 !~ /W/' | grep -E '^(::/1 |(40|80|[1248]00|[1248]000)::/[0-9]+ |2606:4700:4700::1111 |fd12:3456:789a:)' || true
	ls /etc/resolver 2>/dev/null | grep '^ur-tun-helper-try' || true
}
# what this Mac had of them before is not ours
found > "$work/before"
on() { found | grep -vxF -f "$work/before" || true; }

# Waits until nothing of the tunnel is on, or says what is.
gone() {
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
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
	for unit in mine signed other; do
		[ ! -e "$units/$name.$unit.plist" ] || root launchctl bootout "system/$name.$unit" 2>&1 || true
		root rm -f "$units/$name.$unit.plist" "/var/run/$name.$unit.sock"
	done
	root rm -f "$program" "/var/log/$name.log"
	if [ "$installed" = yes ] && [ -e "$real" ]; then "$work/ur" tun helper remove --yes || true; fi
	# a route that part 1 left outside its tunnel, had it been killed in the middle
	for half in ::/1 8000::/1; do
		if on | grep -q "^$half "; then root route -n delete -inet6 -net "$half" || true; fi
	done
	# part 1 says each step: only a default route that it put on and didn't take off is its own
	for family in IPv4 IPv6; do
		link=$(sed -n "s/^  yes  $family the other way.*, the route by \(.*\) itself: ok\$/\1/p" "$work/part1" 2>/dev/null || true)
		if [ -n "$link" ] && ! grep -q "^  yes  $family the other way.* itself off again: ok\$" "$work/part1"; then
			flag=-inet
			[ $family = IPv4 ] || flag=-inet6
			root route -n delete $flag -ifscope "$link" default || true
		fi
	done
	if on | grep -q '^1\.1\.1\.1 '; then root route -n delete -host 1.1.1.1 || true; fi
	if on | grep -q '^2606:4700:4700::1111 '; then root route -n delete -inet6 -host 2606:4700:4700::1111 || true; fi
	[ "$resolver" = there ] || root rmdir /etc/resolver 2>/dev/null || true
	left=$(ls /Library/PrivilegedHelperTools $units /var/run /etc/resolver 2>/dev/null | grep -c 'tun-helper-try\|^network.ur.tun-helper\.[0-9]*\.[0-9]*$' || true)
	echo "Files left: $left. Routes and names left: $(on | grep -c . || true)"
	rm -rf "$work"
}

if [ "${1:-}" = undo ]; then
	undo
	[ ! -e "$real" ] || echo "ur tun's helper itself is installed too. ur tun helper remove takes it away"
	exit
fi

older=no network=no sleeps=no
if [ "${1:-}" = "" ]; then
	echo "Three questions, then it runs by itself, but for one Enter in part 4."
	if ask "Part 4: you turn the network off and on again, about a minute. Include it?"; then network=yes; fi
	if ask "Part 5: the Mac sleeps for about 30 seconds and wakes by itself. Everything on it stops meanwhile. Include it?"; then sleeps=yes; fi
	if ask "Part 6: what passed on 2026-12-29 already. It compiles ur, which can take minutes. Include it?"; then older=yes; fi
fi

echo
echo "Building, as you"
cd "$top/cli"
export CGO_ENABLED=0 GOFLAGS=-mod=mod
go build -o "$work/ur-tun-helper" ./ur-tun-helper
go build -o "$work/try" ./ur-tun-helper/try
go test -c -o "$work/kernel" ./ur-tun-helper
[ "$older" = no ] || go build -gcflags='-N -l' -o "$work/ur" ./ur
chmod 755 "$work"

echo
echo "Installing the helper under this test's own name. sudo asks for your password now"
trap 'undo; summary "It stopped in the middle. "' EXIT
trap 'undo; summary "It was stopped in the middle. "; exit 1' INT TERM
root mkdir -p /Library/PrivilegedHelperTools
root tee "$program" < "$work/ur-tun-helper" > /dev/null
root chmod 755 "$program"
# so that sudo doesn't ask again while you read
while sleep 60; do sudo -n -v 2>/dev/null || exit 0; done &
keeper=$!
unit mine "$uid" own-build
if [ "${1:-}" = "" ]; then
	unit signed "$uid"
	unit other "$(id -u $other)" own-build
fi
mine=/var/run/$name.mine.sock

tests=
[ "${1:-}" = "" ] || tests=LetsBoundSocketsGoRound
begin 1 "What macOS takes and refuses, each route by itself, and where its sockets go then"
echo "   Each line is macOS's answer to one call of the helper's. yes: the helper is built on that answer"
root "$work/kernel" -test.timeout=60s -test.run "^TestRealKernel$tests" -test.count=1 > "$work/part1" 2>&1 || bad=yes
grep -vE '^(PASS|FAIL|ok|---)' "$work/part1" || true
gone "all of it is off"
finish

internet() {
	begin 2 "The Mac's internet traffic goes into the tunnel now, for a few seconds"
	"$work/try" internet "$mine" || bad=yes
	gone "all of it is off"
	finish
}
hold() {
	"$work/try" hold "$mine" > "$work/held" 2>&1 &
	holder=$!
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		if grep -q '^holding' "$work/held"; then return 0; fi
		sleep 0.5
	done
	no "the tunnel to be killed didn't come up: $(cat "$work/held")"
	return 1
}
part1=$bad
internet
if [ "${1:-}" = internet ]; then
	leave_out "3 to 6  which passed on 2026-12-29"
elif [ "$part1$bad" != nono ]; then
	echo
	echo "Parts 3 to 5 need all of this, so they are left out"
	for words in "3  another account, and either side killed" "4  the network's return" "5  sleep"; do leave_out "$words"; done
else
	begin 3 "Again, for a few seconds each: another account, and either side killed"
	if hold; then
		echo "  as $other: try other"
		sudo -u $other "$work/try" other "/var/run/$name.other.sock" "$mine" || bad=yes
		kill -9 $holder
		wait $holder 2>/dev/null || true
		gone "the program that had the tunnel was killed, and the helper took everything off"
	fi
	if hold; then
		root pkill -9 -f "^$program $uid own-build" || no "no helper to kill"
		wait $holder 2>/dev/null || no "the program didn't see the helper's end: $(cat "$work/held")"
		if on | grep -qE '^(1|128\.0/1|8000::/1) '; then no "the internet traffic still goes into the tunnel"; else
			echo "  yes  the helper was killed, and the Mac had its internet back at once"
		fi
		echo "       what it couldn't take off: $(on | tr -s ' ' | tr '\n' ';')"
		"$work/try" clear "$mine" || bad=yes
		gone "the next helper took that off"
	fi
	finish

	if [ "$network" = yes ]; then
		begin 4 "The network goes and comes back"
		echo "   Now: turn Wi-Fi off, or pull the cable. Wait 5 seconds, turn it on, and press Enter once it is back"
		"$work/try" again "$mine" || bad=yes
		gone "all of it is off"
		finish
	else leave_out "4  the network's return"; fi

	if [ "$sleeps" = yes ]; then
		begin 5 "The Mac sleeps now, and wakes by itself"
		{
			root pmset relative wake 40 >&2
			pmset sleepnow >&2
			# this stands still while the Mac sleeps
			sleep 20
			echo
		} | "$work/try" again "$mine" || bad=yes
		gone "all of it is off"
		finish
	else leave_out "5  sleep"; fi
fi

if [ "$older" = no ]; then
	[ "${1:-}" = internet ] || leave_out "6  the small tunnel, who is heard, and ur's own install"
else
	begin 6 "A small tunnel, who is heard, and ur's own install"
	"$work/try" tunnel "$mine" || bad=yes
	"$work/try" refused "/var/run/$name.signed.sock" || bad=yes
	if [ -e "$real" ]; then
		echo "       ur tun's helper is installed on this Mac already, so its install isn't tried"
	else
		echo "   This checkout's ur installs its helper. It asks as it will ask people: answer y"
		installed=yes
		"$work/ur" tun helper install || bad=yes
		"$work/ur" tun helper | tee "$work/said"
		if grep -q 'is installed and works$' "$work/said"; then echo "  yes  it is installed and answers"; else no "it isn't installed, or doesn't answer"; fi
		"$work/ur" doctor --dry-run 2>&1 | grep "tun's helper" || no "ur doctor doesn't name it"
		"$work/ur" tun helper remove --yes || bad=yes
		if [ -e "$real" ] || [ -e /Library/PrivilegedHelperTools/network.ur.tun-helper ]; then no "something of it is left"; else
			echo "  yes  ur removed it whole"
			installed=no
		fi
	fi
	finish
fi

echo
echo "The helper's log, which has no address, name or interface in it:"
cat "/var/log/$name.log" 2>/dev/null || echo "  none"
undo
summary
[ -z "$failed" ]
