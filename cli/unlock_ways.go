// What `ur` tells a person to do where this computer couldn't ask for its unlock, or where its unlock isn't enough
// (sidecar.PersonUnlockReason.Ways): each way on a line, as a command where there is one.

package cli

import (
	"runtime"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The line of a way, on the system goos. ur doesn't know here whether the person has another device, so the browser's
// line says both.
func urUnlockWayWords(way sidecar.PersonUnlockWay, goos string) string {
	switch way {
	case sidecar.PersonUnlockWayPackage:
		return "install the URnetwork package for your system: it adds the part that asks for your password, which an AppImage or a Flatpak alone can't"
	case sidecar.PersonUnlockWayPassword:
		switch goos {
		case "windows":
			return "give your account on this computer a password or a PIN: Settings, Accounts, Sign-in options"
		case "darwin":
			return "give your account on this computer a password: System Settings, Users & Groups"
		}
		return "give your account on this computer a password: sudo passwd, and its name"
	case sidecar.PersonUnlockWayTerminal:
		return "install polkit with its pkttyagent, and run this in a terminal"
	case sidecar.PersonUnlockWayHere:
		return "sign in at the computer itself, and run this there"
	case sidecar.PersonUnlockWayKey:
		return "plug in a security key, make it this device's approval key with ur keys add-presence, and run this again"
	case sidecar.PersonUnlockWayBrowser:
		return "approve it on another device of yours. A browser is one, on this computer too: open ur.io, sign in, let it in here (ur approve lists it), and approve this there"
	}
	return ""
}

// The lines after a refusal for reason, "" for none.
func urUnlockWaysText(reason sidecar.PersonUnlockReason, goos string) string {
	text := &strings.Builder{}
	for _, way := range reason.Ways(false) {
		if words := urUnlockWayWords(way, goos); words != "" {
			text.WriteString("\n  - " + words)
		}
	}
	if text.Len() == 0 {
		return ""
	}
	return "\nIt still waits. What you can do:" + text.String()
}

// urUnlockWaysText on this computer.
func urUnlockWaysHere(reason sidecar.PersonUnlockReason) string {
	return urUnlockWaysText(reason, runtime.GOOS)
}
