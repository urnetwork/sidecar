#!/bin/sh
# Tries ur's tunnel helper on a real Linux with systemd, for what no test without root can show (INTEGRATION.md, TUN-12):
#
#   1  what Linux itself takes and refuses, and where its sockets go then: the helper's own calls, run by root in a network
#      namespace of the test's own, which changes nothing on this computer
#   2  the helper takes the computer's internet traffic, IPv6 too, with the ways round it, and gives it back
#   3  another account gets nothing of yours; and whichever side is killed, all of it goes
#   4  if you say yes: the network goes and comes back while the tunnel is up, and systemd-networkd starts anew where it
#      sets the network up; nothing leaves beside the tunnel meanwhile
#   5  if you say yes: the computer sleeps while the tunnel is up
#   6  a small tunnel with a name, and all of it is gone afterwards
#   7  ur installs its helper, sees it, and removes it
#
# Run it as yourself, from any folder: sh cli/ur-tun-helper/try-on-linux.sh
# It asks what to leave out first, and then sudo may ask for your password. In 2 to 5 the computer's internet traffic goes
# into the tunnel for a few seconds at a time: a connection to it over ssh stands still meanwhile, unless it comes from the
# computer's own link. Every program that takes the traffic lets it go by itself, whatever happens, and the helper then takes
# all of it off. Nothing stays installed: the helper runs under a name of this test's own, and the last step, which also runs
# when you press Ctrl-C, takes everything off again. After a crash in the middle, the same script with the word undo behind it
# does that alone.
#
# It builds the programs from its checkout, or takes the ones that lie beside it, which make try-linux in cli puts into a
# folder to copy to another computer. With all behind it, it asks nothing and does every part but 5. The network then goes
# and comes back by the command in TRY_NETWORK, which gets the word off and then the word on, and without one 4 is left out.
set -eu
# the system's own programs, and Go by its folder: no other runs as root, or gets the password
go=$(go env GOROOT 2> /dev/null || true)
PATH=/usr/bin:/bin:/usr/sbin:/sbin${go:+:$go/bin}
export PATH
case "${1:-}" in "" | all | undo) ;; *) echo "It takes all, undo or nothing."; exit 2 ;; esac
[ "$(uname)" = Linux ] && [ -d /run/systemd/system ] || { echo "This is for a Linux that systemd runs."; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Run it as yourself. It asks sudo for the steps that need root."; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d /tmp/ur-tun-try.XXXXXX)
uid=$(id -u)
# an account that every Linux has and nobody signs in to
other=nobody
other_uid=$(id -u $other)
name=ur-tun-helper-try
folder=/usr/local/libexec/urnetwork
program=$folder/$name
units=/etc/systemd/system
sockets=/run/$name
installed=no
keeper=
passed=
failed=
left_out=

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

# The helper's rules, its routes, which the kernel keeps as protocol 118's, and what leads to this test's range.
found() {
	{ ip -4 rule; ip -6 rule; } | grep -E '^327(62|63):' || true
	{ ip -4 route show table all; ip -6 route show table all; } | grep -E 'proto (118|0x76)|100\.127\.255|fd12:3456:789a' || true
	ip -br link | grep -E '^ur[0-9]+ ' || true
}
# what this computer had of them before is not ours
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

undo() {
	trap - EXIT INT TERM
	[ -z "$keeper" ] || { kill "$keeper" && wait "$keeper"; } 2>/dev/null || true
	echo
	echo "Undoing: the units, the program and this run's folder"
	root systemctl stop "$name@$uid.socket" "$name@$other_uid.socket" "$name@*.service" 2>/dev/null || true
	root rm -f "$units/$name@.socket" "$units/$name@.service" "$program"
	root rm -rf "$sockets"
	root systemctl daemon-reload
	if [ "$installed" = yes ]; then "$work/ur" tun helper remove --yes || true; fi
	# the folders where nothing else is in them
	root rmdir "$folder" 2>/dev/null || true
	left=$(ls "$units" "$folder" /run 2>/dev/null | grep -c "$name" || true)
	echo "Files left: $left. Rules, routes and interfaces left: $(on | grep -c . || true)"
	rm -rf "$work"
}

if [ "${1:-}" = undo ]; then
	undo
	[ ! -e "$units/ur-tun-helper@.socket" ] || echo "ur tun's helper itself is installed too. ur tun helper remove takes it away"
	exit
fi

older=yes network=no sleeps=no
if [ "${1:-}" = "" ]; then
	echo "Two questions, then it runs by itself, but for one Enter in part 4 and one yes in part 7."
	if ask "Part 4: you turn the network off and on again, about a minute, and systemd-networkd starts anew where it runs. Include it?"; then network=yes; fi
	if ask "Part 5: the computer sleeps for about 30 seconds and wakes by itself. Everything on it stops meanwhile. Include it?"; then sleeps=yes; fi
elif [ -n "${TRY_NETWORK:-}" ]; then
	network=yes
fi

if [ -x "$here/kernel" ]; then
	cp "$here/ur-tun-helper" "$here/try" "$here/kernel" "$here/ur-tun-helper@.socket" "$here/ur-tun-helper@.service" "$work/"
	if [ -x "$here/ur" ]; then cp "$here/ur" "$work/"; else older=no; fi
else
	echo
	echo "Building, as you"
	cd "$here/../.."
	cp cli/ur-tun-helper/units/* "$work/"
	cd cli
	export CGO_ENABLED=0 GOFLAGS=-mod=mod
	go build -o "$work/ur-tun-helper" ./ur-tun-helper
	go build -o "$work/try" ./ur-tun-helper/try
	go test -c -o "$work/kernel" ./ur-tun-helper
	go build -gcflags='-N -l' -o "$work/ur" ./ur
fi
chmod 755 "$work"
for kind in socket service; do
	sed "s,/run/ur-tun-helper,$sockets,; s,^ExecStart=.*,ExecStart=$program,; s,^Description=.*,& (a try)," "$work/ur-tun-helper@.$kind" > "$work/$name@.$kind"
done

echo
echo "Installing the helper under this test's own name. sudo may ask for your password now"
trap 'undo; summary "It stopped in the middle. "' EXIT
trap 'undo; summary "It was stopped in the middle. "; exit 1' INT TERM
root mkdir -p "$folder"
root tee "$program" < "$work/ur-tun-helper" > /dev/null
root chmod 755 "$program"
# so that sudo doesn't ask again while you read
while sleep 60; do sudo -n -v 2>/dev/null || exit 0; done &
keeper=$!
for kind in socket service; do root tee "$units/$name@.$kind" < "$work/$name@.$kind" > /dev/null; done
root systemctl daemon-reload
root systemctl start "$name@$uid.socket" "$name@$other_uid.socket"
since=$(date '+%Y-%m-%d %H:%M:%S')
mine=$sockets/$uid.sock

begin 1 "What Linux takes and refuses, and where its sockets go then"
echo "   Each line is Linux' answer to the helper's own calls. yes: the helper is built on that answer"
root "$work/kernel" -test.timeout=60s -test.run '^TestRealKernel' -test.count=1 > "$work/part1" 2>&1 || bad=yes
grep -vE '^(PASS|FAIL|ok|---)' "$work/part1" || true
gone "nothing of it is on this computer"
finish

begin 2 "The computer's internet traffic goes into the tunnel now, for a few seconds"
"$work/try" internet "$mine" || bad=yes
gone "all of it is off"
finish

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
if [ "$bad" != no ]; then
	echo
	echo "Parts 3 to 5 need all of this, so they are left out"
	for words in "3  another account, and either side killed" "4  the network's return" "5  sleep"; do leave_out "$words"; done
else
	begin 3 "Again, for a few seconds each: another account, and either side killed"
	if hold; then
		echo "  as $other: try other"
		sudo -u $other "$work/try" other "$sockets/$other_uid.sock" "$mine" || bad=yes
		kill -9 $holder
		wait $holder 2>/dev/null || true
		gone "the program that had the tunnel was killed, and the helper took everything off"
	fi
	if hold; then
		root pkill -9 -f "^$program" || no "no helper to kill"
		wait $holder 2>/dev/null || no "the program didn't see the helper's end: $(cat "$work/held")"
		if ip route get 203.0.113.1 | grep -qE ' dev ur[0-9]+ '; then no "the internet traffic still goes into the tunnel"; else
			echo "  yes  the helper was killed, and the computer had its internet back at once"
		fi
		echo "       what it couldn't take off: $(on | tr -s ' ' | tr '\n' ';')"
		"$work/try" clear "$mine" || bad=yes
		gone "the next helper took that off"
	fi
	finish

	if [ "$network" = yes ]; then
		begin 4 "The network goes and comes back"
		if [ -n "${TRY_NETWORK:-}" ]; then
			{ sleep 2; root $TRY_NETWORK off >&2; sleep 5; root $TRY_NETWORK on >&2; echo; } | "$work/try" again "$mine" || bad=yes
		else
			echo "   Now: turn Wi-Fi off, or pull the cable. Wait 5 seconds, turn it on, and press Enter once it is back"
			"$work/try" again "$mine" || bad=yes
		fi
		if systemctl -q is-active systemd-networkd; then
			echo "   systemd-networkd starts anew, which takes off every rule and way that isn't its own or the kernel's"
			{ sleep 2; root systemctl restart systemd-networkd >&2; sleep 5; echo; } | "$work/try" again "$mine" || bad=yes
		fi
		gone "all of it is off"
		finish
	else leave_out "4  the network's return"; fi

	if [ "$sleeps" = yes ]; then
		begin 5 "The computer sleeps now, and wakes by itself"
		{ root rtcwake -m mem -s 30 >&2; sleep 10; echo; } | "$work/try" again "$mine" || bad=yes
		gone "all of it is off"
		finish
	else leave_out "5  sleep"; fi
fi

install=yes
if [ "$older" = no ] || [ -e "$units/ur-tun-helper@.socket" ] || [ -e /usr/lib/systemd/system/ur-tun-helper@.socket ]; then
	install=no
	leave_out "7  ur's own install: no ur lies beside this script, or ur tun's helper is on this computer already"
fi
begin 6 "A small tunnel with a name"
"$work/try" tunnel "$mine" || bad=yes
gone "all of it is off"
finish
if [ "$install" = yes ]; then
	begin 7 "ur installs its helper, sees it, and removes it"
	echo "   This checkout's ur installs its helper${1:+, without a question}"
	installed=yes
	"$work/ur" tun helper install ${1:+--yes} || bad=yes
	"$work/ur" tun helper | tee "$work/said"
	if grep -q 'is installed and works$' "$work/said"; then echo "  yes  it is installed and answers"; else no "it isn't installed, or doesn't answer"; fi
	"$work/ur" doctor --dry-run 2>&1 | grep "tun's helper" || no "ur doctor doesn't name it"
	"$work/ur" tun helper remove --yes || bad=yes
	if [ -e "$units/ur-tun-helper@.socket" ] || [ -e "$folder/ur-tun-helper" ] || [ -e "/run/ur-tun-helper/$uid.sock" ]; then
		no "something of it is left"
	else
		echo "  yes  ur removed it whole"
		installed=no
	fi
	finish
fi

echo
echo "The helper's words in the journal, with no address, name or interface in them:"
sudo journalctl -q --no-pager -o short-iso --since "$since" -t "$name" 2>/dev/null | cut -d' ' -f1,3- || echo "  none"
undo
summary
[ -z "$failed" ]
