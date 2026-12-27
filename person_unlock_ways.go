//go:build !ios_extension

// What a person can do where this computer couldn't ask them for its unlock, so that nobody stands before a request
// with no way on (§15.8; owner decision 1423): a Linux account that only the AppImage or the Flatpak serves, a Windows
// account with no password, a server with no screen. The unlock itself stays as strict as it is: none of these is a
// weaker yes, each is another place or another proof.

package sidecar

// One of them. `ur` and the apps show words for it, in the order Ways gives.
type PersonUnlockWay string

const (
	// Another device of the person's that can approve.
	PersonUnlockWayDevice PersonUnlockWay = "device"
	// Linux: ur's package, which installs the part that asks for the password. The AppImage and the Flatpak alone can't.
	PersonUnlockWayPackage PersonUnlockWay = "package"
	// A password for the person's account on this computer, or on Windows a PIN.
	PersonUnlockWayPassword PersonUnlockWay = "password"
	// Linux: `ur approve` in a terminal, where polkit asks with no desktop's help.
	PersonUnlockWayTerminal PersonUnlockWay = "terminal"
	// The computer's own screen, for who came over a remote session.
	PersonUnlockWayHere PersonUnlockWay = "here"
	// An approval key of this device: a security key, or what the computer has. It asks the person itself.
	PersonUnlockWayKey PersonUnlockWay = "key"
	// ur.io in a browser, on this computer too: it is a device of its own, once the person let it in.
	PersonUnlockWayBrowser PersonUnlockWay = "browser"
)

// The ways that are open after a refusal for this reason, the nearest first; none for a reason that the person's next
// try answers, as a prompt they closed. otherDevice says that they have another device that can approve.
func (self PersonUnlockReason) Ways(otherDevice bool) []PersonUnlockWay {
	ways := []PersonUnlockWay{}
	switch self {
	case PersonUnlockNotInstalled:
		ways = append(ways, PersonUnlockWayPackage)
	case PersonUnlockNotSetUp:
		ways = append(ways, PersonUnlockWayPassword)
	case PersonUnlockNoAgent:
		ways = append(ways, PersonUnlockWayTerminal)
	case PersonUnlockNoDisplay:
		ways = append(ways, PersonUnlockWayHere)
	case PersonUnlockNeverAsks, PersonUnlockUnsupported, PersonUnlockFailed, ApprovalsUnlockNotSingle, ApprovalsUnlockPolicy:
		// nothing on this computer mends these: the rules of its administrator, of its system or of the network
	default:
		return nil
	}
	if otherDevice {
		ways = append([]PersonUnlockWay{PersonUnlockWayDevice}, ways...)
	}
	return append(ways, PersonUnlockWayKey, PersonUnlockWayBrowser)
}
