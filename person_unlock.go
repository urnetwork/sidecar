//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// The computer's own unlock, asked for by the program that holds ur's keys itself (§15.8, D-CORE-13; owner decisions
// 1102, 1269): ur daemon, also where a desktop app runs it in its own process (person_unlock_daemon.go), or a Mac app,
// which runs its Sidecar without one. Touch ID, Windows Hello or the account's password, through whatever PersonUnlock
// cli/ or the app sets for the system. It answers what a program's
// word cannot: the flag of a confirmed call is any same-user program's to send (owner decision 47), a system's unlock
// is not. Unlike the presence provider (daemon_presence.go) it needs no key registered, and it says to the person what
// they allow.
//
//	one prompt    a process shows one at a time. A second asking while one is open ends both, so a program that asks
//	              at the moment a person expects their own app's prompt gets nothing, and the person hears of it
//	one answer    an unlock answers the asking that is open and no other: nothing is kept that a later call could use
//	an end        a prompt ends with its caller, by PromptTimeout, and where the system takes prompts back it goes from
//	              the screen. One the system cannot take back is answered to nobody, and no other opens over it
//	a limit       PromptMaxCount prompts within PromptWindow, and none for DeclinePause once DeclineMaxCount in a row
//	              were turned down, so no program wears a person out by asking. A computer that can't ask shows no
//	              prompt, and none counts there
//
// A system that would say yes without asking the person, one with nobody at its screen and one whose account has
// nothing to unlock with are refusals with a reason. There is no weaker way in their place.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// What an unlock is for. A login's fields have their own names (MailSecretField).
type PersonUnlockPurpose string

const (
	PersonUnlockPassword PersonUnlockPurpose = PersonUnlockPurpose(MailSecretPassword)
	PersonUnlockCode     PersonUnlockPurpose = PersonUnlockPurpose(MailSecretCode)
	PersonUnlockNotes    PersonUnlockPurpose = PersonUnlockPurpose(MailSecretNotes)
	// One sign-in with a login's passkey, and making one, in the place of any the login holds. No call answers the
	// passkey's private key (mail_passkey_daemon.go).
	PersonUnlockPasskeyUse PersonUnlockPurpose = "passkey"
	PersonUnlockPasskeyNew PersonUnlockPurpose = "passkey_new"
	// The end of a login (mail_login_end.go): its lists left, its address burned for good and the login put in Trash, and
	// the same for a login whose address stays or is gone already.
	PersonUnlockLoginEnd   PersonUnlockPurpose = "login_end"
	PersonUnlockLoginTrash PersonUnlockPurpose = "login_trash"
	// The logins and the mail that the removed device that the prompt names had deleted, deleted for good
	// (mail_unchecked.go).
	PersonUnlockRemovedDelete PersonUnlockPurpose = "removed_delete"
	// A link to another device of the person, whose agent sessions the app then opens and controls. Whoever asks keeps
	// the end that the prompt says.
	PersonUnlockDeviceLink PersonUnlockPurpose = "device_link"
	// One login as root in an enclave of the person's, to open a terminal or to run one command (ssh_root_login.go).
	PersonUnlockEnclaveRoot PersonUnlockPurpose = "enclave_root"
	// One request of this computer's own (owner decision 1151): one act that is over once it ran, and the same for an
	// agent that had read content from outside, which the prompt then says.
	PersonUnlockApprove        PersonUnlockPurpose = "approve"
	PersonUnlockApproveOutside PersonUnlockPurpose = "approve_outside"
	// One request whose yes lasts until the person takes it back, which a key held here then signs (owner decision 1272),
	// and the same for an agent that had read content from outside.
	PersonUnlockApproveLasting        PersonUnlockPurpose = "approve_lasting"
	PersonUnlockApproveLastingOutside PersonUnlockPurpose = "approve_lasting_outside"
	// One request that the person started themselves at this computer and whose yes lasts, which the unlock alone approves
	// (owner decision 1472), and the same where it was filed in a run that had read content from outside.
	PersonUnlockApproveStart        PersonUnlockPurpose = "approve_start"
	PersonUnlockApproveStartOutside PersonUnlockPurpose = "approve_start_outside"
	// One act that a key held here then signs, since the network's policy takes no unlock for it (owner decision 1288), and
	// the same for an agent that had read content from outside.
	PersonUnlockApproveKey        PersonUnlockPurpose = "approve_key"
	PersonUnlockApproveKeyOutside PersonUnlockPurpose = "approve_key_outside"
	// The one request that lasts: this computer receives its person's mail until they turn it off (owner decision 1152).
	PersonUnlockMailReceive PersonUnlockPurpose = "mail_receive"
	// The first pass over all of ur's keys on this computer (owner decision 1178).
	PersonUnlockFirstPass PersonUnlockPurpose = "first_pass"
	// Another device let into the network that the prompt names (owner decision 1489; person_unlock_device.go).
	PersonUnlockDeviceAdmit PersonUnlockPurpose = "device_admit"
	// This device's first approval key in the network that the prompt names, which a program brings (person_unlock_device.go).
	PersonUnlockKeyAdd PersonUnlockPurpose = "key_add"
	// An auth key whose devices are let into the network that the prompt names without a question to anybody (owner
	// decision 1611; person_unlock_device.go).
	PersonUnlockAuthKey PersonUnlockPurpose = "auth_key"
	// A recovery code of the network that the prompt names, which takes the place of the one before it (owner decision 1151).
	PersonUnlockRecoveryCode PersonUnlockPurpose = "recovery_code"
	// The first set-up of the network that the prompt names, on this computer (daemon_network_start.go).
	PersonUnlockNetworkStart PersonUnlockPurpose = "network_start"
	// The move of this computer's storage to our servers for the network that the prompt names, and going on without the
	// device that did the moving, which leaves the network: before anything is given up, and with the folders that can't be
	// kept without it (daemon_storage_move.go).
	PersonUnlockStorageMove PersonUnlockPurpose = "storage_move"
	// The move of the storage of the network that the prompt names to one of the person's own devices, home from our
	// servers or from another device (daemon_storage_home.go).
	PersonUnlockStorageHome        PersonUnlockPurpose = "storage_home"
	PersonUnlockStorageMoveWithout PersonUnlockPurpose = "storage_move_without"
	PersonUnlockStorageMoveLeave   PersonUnlockPurpose = "storage_move_leave"
	// A readable copy of all that the person has in the network that the prompt names, into the folder it names, and the
	// same with their saved logins (daemon_takeout.go; owner decisions 1497, 1500).
	PersonUnlockTakeout       PersonUnlockPurpose = "takeout"
	PersonUnlockTakeoutLogins PersonUnlockPurpose = "takeout_logins"
	// One use of a login in a web page (mail_browser.go), for the site and in the browser that the prompt names: its
	// password, its one-time code, one sign-in with its passkey, a passkey made for it, and a new address with a password.
	PersonUnlockFillPassword   PersonUnlockPurpose = "fill_password"
	PersonUnlockFillCode       PersonUnlockPurpose = "fill_code"
	PersonUnlockFillPasskey    PersonUnlockPurpose = "fill_passkey"
	PersonUnlockFillPasskeyNew PersonUnlockPurpose = "fill_passkey_new"
	PersonUnlockFillAddress    PersonUnlockPurpose = "fill_address"
	// A web browser that may ask for those from then on, in the network that the prompt names.
	PersonUnlockBrowserPair PersonUnlockPurpose = "browser_pair"
	// One private value that an agent asked for, given to the one call that the person read in its dialog
	// (human_unlock.go), and the same for an agent that had read content from outside.
	PersonUnlockPrivateValue        PersonUnlockPurpose = "private_value"
	PersonUnlockPrivateValueOutside PersonUnlockPurpose = "private_value_outside"
)

// How the person ends what PersonUnlockMailReceive allows, as its prompt says it beside the app, which not everybody has
// ur next to (owner decision 1226).
const personUnlockMailOff = "ur mail disable"

// How the person ends what PersonUnlockApproveStart allows: where the app has it, and ur's command.
const personUnlockTakeBack = "in the app under Settings, Approvals, or with \"ur approvals take-back\""

// What the person is asked to allow. A login's purposes take Site and Account, one line each, and either may be empty.
type PersonUnlockPrompt struct {
	Purpose PersonUnlockPurpose
	Site    string
	Account string
	// PersonUnlockEnclaveRoot's: the enclave's name.
	// PersonUnlockDeviceLink's, PersonUnlockRemovedDelete's, PersonUnlockStorageMoveWithout's and
	// PersonUnlockStorageMoveLeave's: the device's name, which
	// is another computer's text, and for the first the eight hexadecimal digits of its short id where another device of the
	// person has that name, else empty. PersonUnlockDeviceAdmit's device goes by the first ten digits of the number that the
	// person compared, in groups of five, or by its short id where no number is known.
	Device        string
	DeviceShortId string
	DeviceNumber  string
	// A request's: what it does and to what, as ApprovalUnlockAsk.Act has it, the name of the agent that asks or whose limit
	// the person raises, which is the agent's own choice and may be empty, and the code the app shows beside the request.
	Act   string
	Agent string
	Code  string
	// PersonUnlockRecoveryCode's, PersonUnlockNetworkStart's, PersonUnlockStorageMove's, PersonUnlockDeviceAdmit's,
	// PersonUnlockKeyAdd's, PersonUnlockAuthKey's, PersonUnlockEnclaveRoot's and a takeout's: the network's name.
	Network string
	// PersonUnlockEnclaveRoot's: the command, empty for a terminal.
	Command string
	// PersonUnlockAuthKey's: how many devices the key lets in.
	DeviceCount int
	// A takeout's: the whole path of the folder that the copy goes into.
	Folder string
	// PersonUnlockStorageMoveLeave's: how many folders the yes puts in the trash, the names of as many as a person reads at a
	// glance, and how many it leaves closed that are someone else's.
	FolderCount int
	FolderNames string
	ClosedCount int
	// A fill's and PersonUnlockBrowserPair's: the web browser. The latter's Code is the number that the browser shows.
	Browser string
	// A private value's: its name, and the whole address or the computer that it goes to. Agent asks for it.
	Value       string
	Destination string
}

// How many folders a prompt names, and how much of one's path.
const (
	personUnlockFolderNameMaxCount = 3
	personUnlockFolderMaxCount     = 120
	// how much of a command
	personUnlockCommandMaxCount = 300
)

// How long a private value's destination may be, which a prompt never cuts: an https origin of the longest host name fits.
const personUnlockDestinationMaxCount = 300

// Whether the prompt is for a request, which takes Act and Code.
func (self *PersonUnlockPrompt) request() bool {
	switch self.Purpose {
	case PersonUnlockApprove, PersonUnlockApproveOutside, PersonUnlockApproveLasting, PersonUnlockApproveLastingOutside,
		PersonUnlockApproveKey, PersonUnlockApproveKeyOutside, PersonUnlockApproveStart, PersonUnlockApproveStartOutside, PersonUnlockMailReceive:
		return true
	}
	return false
}

// Whether the prompt is for a takeout, which takes Network and Folder.
func (self *PersonUnlockPrompt) takeout() bool {
	return self.Purpose == PersonUnlockTakeout || self.Purpose == PersonUnlockTakeoutLogins
}

// Whether the prompt is for a web page, which takes Site and Browser, and Account where the login has one.
func (self *PersonUnlockPrompt) fill() bool {
	switch self.Purpose {
	case PersonUnlockFillPassword, PersonUnlockFillCode, PersonUnlockFillPasskey, PersonUnlockFillPasskeyNew, PersonUnlockFillAddress:
		return true
	}
	return false
}

// Whether the prompt is for a private value, which takes Value and Destination.
func (self *PersonUnlockPrompt) privateValue() bool {
	return self.Purpose == PersonUnlockPrivateValue || self.Purpose == PersonUnlockPrivateValueOutside
}

// Whether the prompt says enough for a person to answer it.
func (self *PersonUnlockPrompt) whole() bool {
	switch {
	case self.Purpose == PersonUnlockDeviceLink:
		return mailSecretLine(self.Device) != "" && (self.DeviceShortId == "" || personUnlockShortId(self.DeviceShortId))
	case self.request():
		return promptLine(self.Act) != "" && self.Code != ""
	case self.Purpose == PersonUnlockEnclaveRoot:
		return mailSecretLine(self.Network) != "" && mailSecretLine(self.Device) != "" && self.DeviceShortId == "" && (self.Command == "" || promptLine(self.Command) != "")
	case self.Purpose == PersonUnlockDeviceAdmit:
		return mailSecretLine(self.Network) != "" && (personUnlockNumber(self.DeviceNumber) || self.DeviceNumber == "" && personUnlockShortId(self.DeviceShortId))
	case self.Purpose == PersonUnlockRecoveryCode, self.Purpose == PersonUnlockNetworkStart, self.Purpose == PersonUnlockStorageMove, self.Purpose == PersonUnlockStorageHome,
		self.Purpose == PersonUnlockKeyAdd:
		return mailSecretLine(self.Network) != ""
	case self.Purpose == PersonUnlockAuthKey:
		return mailSecretLine(self.Network) != "" && 0 < self.DeviceCount
	case self.takeout():
		return mailSecretLine(self.Network) != "" && promptLine(self.Folder) != ""
	case self.fill():
		return mailSecretLine(self.Site) != "" && mailSecretLine(self.Browser) != ""
	case self.privateValue():
		return mailSecretLine(self.Value) != "" && promptLine(self.Destination) != "" && len([]rune(self.Destination)) <= personUnlockDestinationMaxCount
	case self.Purpose == PersonUnlockBrowserPair:
		return mailSecretLine(self.Network) != "" && mailSecretLine(self.Browser) != "" && mailBrowserCodeShaped(self.Code)
	case self.Purpose == PersonUnlockStorageMoveWithout, self.Purpose == PersonUnlockRemovedDelete:
		return mailSecretLine(self.Device) != "" && self.DeviceShortId == ""
	case self.Purpose == PersonUnlockStorageMoveLeave:
		return mailSecretLine(self.Device) != "" && self.DeviceShortId == "" && 0 <= self.FolderCount && 0 <= self.ClosedCount && 0 < self.FolderCount+self.ClosedCount
	}
	return true
}

// Sets the folders that a PersonUnlockStorageMoveLeave is about: those that go to the trash by their names, "" for one
// without, and how many others stay closed. The count is always of all.
func (self *PersonUnlockPrompt) setFolders(names []string, closedCount int) {
	self.FolderCount, self.FolderNames, self.ClosedCount = len(names), "", closedCount
	shown := []string{}
	for _, name := range names {
		if line := mailSecretLine(name); line != "" && len(shown) < personUnlockFolderNameMaxCount {
			shown = append(shown, line)
		}
	}
	if len(shown) == 0 {
		return
	}
	self.FolderNames = strings.Join(shown, ", ")
	if len(shown) < len(names) {
		self.FolderNames += fmt.Sprintf(" and %d more", len(names)-len(shown))
	}
}

// What a PersonUnlockStorageMoveLeave does to the folders, as every system's prompt says it.
func (self *PersonUnlockPrompt) FolderWords() string {
	folders := func(count int) string {
		if count == 1 {
			return "1 folder"
		}
		return fmt.Sprintf("%d folders", count)
	}
	parts := []string{}
	if 0 < self.FolderCount {
		words := "put " + folders(self.FolderCount) + " in the trash"
		if names := promptLine(self.FolderNames); names != "" {
			words += " (" + names + ")"
		}
		parts = append(parts, words)
	}
	if self.ClosedCount == 1 {
		parts = append(parts, "leave "+folders(1)+" closed that isn't yours")
	} else if 1 < self.ClosedCount {
		parts = append(parts, "leave "+folders(self.ClosedCount)+" closed that aren't yours")
	}
	return strings.Join(parts, " and ")
}

// Who asks, as a request's prompt names them: the agent in quotes, no quote inside them.
func (self *PersonUnlockPrompt) asker() string {
	agent := strings.ReplaceAll(mailSecretLine(self.Agent), "\"", "?")
	if agent == "" {
		return "asked for on this computer"
	}
	return "for the agent \"" + agent + "\" on this computer"
}

// Whether text is eight lowercase hexadecimal digits, as a short id is.
func personUnlockShortId(text string) bool {
	return len(text) == 8 && strings.Trim(text, "0123456789abcdef") == ""
}

// How many characters of a number that the person compared a prompt shows: two of its groups of five digits.
const personUnlockNumberByteCount = 2*sidecarSafetyNumberGroupDigits + 1

// Whether text is the beginning of a number that a person compared, as DeviceNumber has it.
func personUnlockNumber(text string) bool {
	first, second, ok := strings.Cut(text, " ")
	return ok && len(first) == sidecarSafetyNumberGroupDigits && len(second) == sidecarSafetyNumberGroupDigits &&
		strings.Trim(first+second, "0123456789") == ""
}

// What a PersonUnlockDeviceAdmit's device is known by.
func (self *PersonUnlockPrompt) deviceMark() string {
	if self.DeviceNumber != "" {
		return "number begins " + self.DeviceNumber
	}
	return "ID begins " + self.DeviceShortId
}

// The device as a prompt names it: "dana-laptop" in quotes, no quote inside them, its short id beside it.
func (self *PersonUnlockPrompt) device() string {
	name := "\"" + strings.ReplaceAll(mailSecretLine(self.Device), "\"", "?") + "\""
	if self.DeviceShortId != "" {
		name += " (" + self.DeviceShortId + ")"
	}
	return name
}

// The web browser as a prompt names it.
func (self *PersonUnlockPrompt) browser() string {
	return strings.ReplaceAll(mailSecretLine(self.Browser), "\"", "?")
}

// The private value as a prompt names it, in quotes that its name can't close.
func (self *PersonUnlockPrompt) value() string {
	return "\"" + strings.ReplaceAll(mailSecretLine(self.Value), "\"", "?") + "\""
}

// The network as a prompt names it, in quotes that its name can't close.
func (self *PersonUnlockPrompt) network() string {
	return "\"" + strings.ReplaceAll(mailSecretLine(self.Network), "\"", "?") + "\""
}

// The folder as a prompt names it, in quotes that its path can't close. Of a long path the end stays, which tells one folder
// from another.
func (self *PersonUnlockPrompt) FolderPath() string {
	runes := []rune(promptLine(self.Folder))
	if personUnlockFolderMaxCount < len(runes) {
		runes = append([]rune("…"), runes[len(runes)-personUnlockFolderMaxCount:]...)
	}
	return "\"" + strings.ReplaceAll(string(runes), "\"", "?") + "\""
}

// The prompt in words, beginning small: the systems write it after the program's name, or as a sentence of its own.
func (self *PersonUnlockPrompt) Words() string {
	if self.Purpose == PersonUnlockDeviceLink {
		return "open and control agent sessions on " + self.device() + ". This lasts until the app closes, 12 hours at most"
	}
	if self.request() {
		request := promptLine(self.Act) + ", " + self.asker() + " (request " + self.Code + ")"
		switch self.Purpose {
		case PersonUnlockMailReceive:
			return "let this computer " + request + ". This lasts until you stop receiving mail on this computer, in the app or with \"" + personUnlockMailOff + "\""
		case PersonUnlockApproveOutside:
			return "approve: " + request + ". The agent had read content from outside"
		case PersonUnlockApproveLasting:
			return "approve: " + request + ". Your key approves this, and it lasts until you take it back in the app"
		case PersonUnlockApproveLastingOutside:
			return "approve: " + request + ". Your key approves this, and it lasts until you take it back in the app. The agent had read content from outside"
		case PersonUnlockApproveStart:
			return "approve: " + request + ". This lasts until its end or until you take it back, " + personUnlockTakeBack
		case PersonUnlockApproveStartOutside:
			return "approve: " + request + ". This lasts until its end or until you take it back, " + personUnlockTakeBack +
				". It was asked for beside content from outside"
		case PersonUnlockApproveKey:
			return "approve: " + request + ". Your key approves this: your network takes no approval by this computer's unlock alone"
		case PersonUnlockApproveKeyOutside:
			return "approve: " + request + ". Your key approves this: your network takes no approval by this computer's unlock alone. The agent had read content from outside"
		}
		return "approve: " + request
	}
	if self.privateValue() {
		words := "give the private value " + self.value() + " to " + promptLine(self.Destination) + ", for one use, " + self.asker()
		if self.Purpose == PersonUnlockPrivateValueOutside {
			words += ". The agent had read content from outside"
		}
		return words
	}
	switch self.Purpose {
	case PersonUnlockEnclaveRoot:
		return "log in as root to your cloud computer " + self.device() + " in the network " + self.network() + ", and " + self.CommandWords() +
			". Root can change everything there"
	case PersonUnlockFirstPass:
		return "set a pass that opens all of ur's keys on this computer"
	case PersonUnlockDeviceAdmit:
		return "let another device into the network " + self.network() + ", the one whose " + self.deviceMark() +
			". Whoever has that device can then act there"
	case PersonUnlockKeyAdd:
		return "add an approval key on this computer for the network " + self.network() +
			". Whoever has the key can approve as you here, and let in other devices"
	case PersonUnlockAuthKey:
		devices := "1 device"
		if self.DeviceCount != 1 {
			devices = fmt.Sprintf("%d devices", self.DeviceCount)
		}
		return "make a key that lets " + devices + " into the network " + self.network() +
			" without asking anybody. Whoever has the key can bring a device in"
	case PersonUnlockRecoveryCode:
		return "make a recovery code for the network " + self.network() +
			", in the place of any older one. Whoever has the code can sign a device in as you"
	case PersonUnlockNetworkStart:
		return "set up Burner, Bot and Storage for the network " + self.network() + " on this computer, as its first device"
	case PersonUnlockStorageMove:
		return "move this computer's storage for the network " + self.network() + " to URnetwork, where the network's own devices can read it"
	case PersonUnlockStorageHome:
		return "move the storage of the network " + self.network() + " to a device of yours, which then has the only copy"
	case PersonUnlockTakeout:
		return "copy everything you have in the network " + self.network() + " into the folder " + self.FolderPath() + ", as files that any program on this computer can read"
	case PersonUnlockTakeoutLogins:
		return "copy everything you have in the network " + self.network() + ", with all your saved logins and their passwords, into the folder " + self.FolderPath() + ", as files that any program on this computer can read"
	case PersonUnlockRemovedDelete:
		return "delete for good all the saved logins and the mail that the removed device " + self.device() + " had deleted"
	case PersonUnlockStorageMoveWithout:
		return "go on without the device " + self.device() + " and remove it from your network. What only that device has is lost"
	case PersonUnlockStorageMoveLeave:
		return "go on without the device " + self.device() + ", remove it from your network and " + self.FolderWords() + ". What only that device has is lost"
	}
	if self.Purpose == PersonUnlockBrowserPair {
		return "let " + self.browser() + " ask for logins, addresses and passkeys from Burner in the network " + self.network() +
			". It shows the number " + self.Code + ". Each one still takes an unlock"
	}
	words := "show a password"
	switch self.Purpose {
	case PersonUnlockFillPassword:
		words = "fill in the password"
	case PersonUnlockFillCode:
		words = "fill in the one-time code"
	case PersonUnlockFillPasskey:
		words = "sign in with a passkey"
	case PersonUnlockFillPasskeyNew:
		words = "make a passkey"
	case PersonUnlockFillAddress:
		words = "make a new address and password"
	case PersonUnlockCode:
		words = "show a one-time code"
	case PersonUnlockNotes:
		words = "show the notes, which hold old passwords,"
	case PersonUnlockPasskeyUse:
		words = "sign in with a passkey"
	case PersonUnlockPasskeyNew:
		words = "make a passkey"
	case PersonUnlockLoginEnd:
		words = "leave any mailing lists, burn the address for good and delete the login"
	case PersonUnlockLoginTrash:
		words = "delete the login"
	}
	if self.fill() {
		words += " for " + mailSecretLine(self.Site)
		if account := mailSecretLine(self.Account); account != "" {
			words += ", account " + account + ","
		}
		return words + " in " + self.browser()
	}
	switch {
	case self.Site != "" && self.Account != "":
		return words + " for " + self.Site + ", account " + self.Account
	case self.Site != "":
		return words + " for " + self.Site
	case self.Account != "":
		return words + " for account " + self.Account
	}
	return words + " for a login that has no name"
}

// What a PersonUnlockEnclaveRoot's login does there. A command stands in quotes that nothing in it closes, and one that is
// too long to show says how long it is.
func (self *PersonUnlockPrompt) CommandWords() string {
	command := []rune(strings.ReplaceAll(promptLine(self.Command), "\"", "'"))
	switch {
	case len(command) == 0:
		return "open a terminal there"
	case personUnlockCommandMaxCount < len(command):
		return fmt.Sprintf("run a command of %d characters there that begins \"%s…\"", len(command), string(command[:personUnlockCommandMaxCount]))
	}
	return "run \"" + string(command) + "\" there"
}

// The prompt as whole sentences, for a system's dialog that shows a text of its own.
func (self *PersonUnlockPrompt) Sentences() string {
	if self.request() {
		return "ur was asked to " + self.Words() + ". Unlock only if you have read this request in the app or with \"ur approve\"."
	}
	if self.privateValue() {
		return "ur was asked to " + self.Words() + ". Unlock only if you have read this request in the app or with \"ur secrets answer\"."
	}
	return "ur was asked to " + self.Words() + ". Unlock only if you asked for this just now."
}

// The computer's unlock on one system. cli/ holds one per system, and a test a fake.
type PersonUnlock interface {
	// Asks the person to unlock for prompt, and answers nil only where the system itself says that they did, just now
	// and for this asking. A *PersonUnlockRefusal otherwise. It returns once the prompt is off the screen: soon after
	// ctx ends where the system takes a prompt back, else when the person closed it. One call runs at a time.
	Unlock(ctx context.Context, prompt *PersonUnlockPrompt) error
}

// How often and how long a person is asked.
type PersonUnlockSettings struct {
	// How long a prompt waits for the person: 2 min.
	PromptTimeout time.Duration
	// The most prompts within PromptWindow: 6 in 1 min.
	PromptMaxCount int
	PromptWindow   time.Duration
	// This many prompts in a row that a person turned down or let pass, 3, and no more are shown for DeclinePause, 5 min.
	DeclineMaxCount int
	DeclinePause    time.Duration
}

// See PersonUnlockSettings.
func DefaultPersonUnlockSettings() *PersonUnlockSettings {
	return &PersonUnlockSettings{
		PromptTimeout:   2 * time.Minute,
		PromptMaxCount:  6,
		PromptWindow:    time.Minute,
		DeclineMaxCount: 3,
		DeclinePause:    5 * time.Minute,
	}
}

// One prompt.
type personUnlockAsking struct {
	// ends the prompt's context
	cancel context.CancelFunc
	// another asking came meanwhile
	otherAsked bool
	// closed once its prompt is off the screen
	gone chan struct{}
	// when it opened, as it stands in the desk's promptTimes
	time time.Time
}

// The prompts of one process: the file header's limits, over the unlock current answers at each asking. An app that opens
// one Sidecar after another keeps one desk for all of them, so that no reopening forgets what a person turned down.
type PersonUnlockDesk struct {
	unlock   func() PersonUnlock
	clock    Clock
	log      Logger
	settings *PersonUnlockSettings
	// keeps beyond this process that this computer asked its person, after each prompt that did; nil where nothing does
	keepAsked func()

	stateLock sync.Mutex
	// the prompt on the screen, whether or not anyone still waits for it
	asking *personUnlockAsking
	// when the last ones opened, the oldest first, as many as count
	promptTimes  []time.Time
	declineCount int
	pausedUntil  time.Time
	// a person answered a prompt here, or let one pass: this computer can ask
	asks bool
}

// Whether a prompt of this desk was on the screen for a person, so that this computer can ask, whatever it says next.
func (self *PersonUnlockDesk) hasAsked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asks
}

// A desk over unlock, nil for a computer that has none. Real time where clock is nil, no logging where log is.
func NewPersonUnlockDesk(unlock PersonUnlock, clock Clock, log Logger) *PersonUnlockDesk {
	return newPersonUnlockDesk(func() PersonUnlock { return unlock }, clock, log, nil)
}

// Starts a wait on the person within ctx, until the answer is called: a daemon's request has a bound that stands still
// meanwhile (person_unlock_daemon.go).
var personUnlockWait = func(ctx context.Context) func() { return func() {} }

// A desk over the unlock current answers; nil settings are DefaultPersonUnlockSettings.
func newPersonUnlockDesk(current func() PersonUnlock, clock Clock, log Logger, settings *PersonUnlockSettings) *PersonUnlockDesk {
	if settings == nil {
		settings = DefaultPersonUnlockSettings()
	}
	if log == nil {
		log = NewNoopLogger()
	}
	return &PersonUnlockDesk{unlock: current, clock: clockOrReal(clock), log: log, settings: settings}
}

// Asks the person to unlock for prompt: nil once they did, a *PersonUnlockRefusal otherwise.
func (self *PersonUnlockDesk) ask(ctx context.Context, prompt *PersonUnlockPrompt) error {
	return self.askBy(ctx, prompt, self.unlock())
}

// See ask, for an app that holds the desk itself.
func (self *PersonUnlockDesk) Ask(ctx context.Context, prompt *PersonUnlockPrompt) error {
	return self.ask(ctx, prompt)
}

// ask by unlock in the place of the desk's own: a key's prompt, which is one of the desk's like every other.
func (self *PersonUnlockDesk) askBy(ctx context.Context, prompt *PersonUnlockPrompt, unlock PersonUnlock) error {
	refuse := func(reason PersonUnlockReason) error { return &PersonUnlockRefusal{Reason: reason} }
	if unlock == nil {
		return refuse(PersonUnlockUnsupported)
	}
	if ctx.Err() != nil {
		return refuse(PersonUnlockEnded)
	}
	if !prompt.whole() {
		return refuse(PersonUnlockFailed)
	}
	promptCtx, cancel := context.WithCancel(ctx)
	asking := &personUnlockAsking{cancel: cancel, gone: make(chan struct{})}
	if reason := self.open(asking); reason != "" {
		cancel()
		return refuse(reason)
	}
	stopTimeout := ClockAfterFuncAt(self.clock, self.clock.Now().Add(self.settings.PromptTimeout), cancel)
	answered := make(chan error, 1)
	resume := personUnlockWait(ctx)
	go func() {
		// a system may keep its prompt past ctx, and until it is gone no other opens
		err := unlock.Unlock(promptCtx, prompt)
		self.close(asking)
		answered <- err
	}()
	defer func() {
		if self.keepAsked != nil && self.hasAsked() {
			self.keepAsked()
		}
	}()
	defer resume()
	defer stopTimeout()
	defer cancel()
	select {
	case err := <-answered:
		return self.outcome(ctx, promptCtx, asking, err)
	case <-promptCtx.Done():
		// also where the prompt was answered at the same moment: nobody waited for it
		return self.outcome(ctx, promptCtx, asking, promptCtx.Err())
	}
}

// Takes the screen for asking, or says why it has none.
func (self *PersonUnlockDesk) open(asking *personUnlockAsking) PersonUnlockReason {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	if self.asking != nil {
		if self.asking.otherAsked || self.asking.cancel == nil {
			return PersonUnlockStillOpen
		}
		self.asking.otherAsked = true
		self.asking.cancel()
		return PersonUnlockOtherAsked
	}
	for len(self.promptTimes) != 0 && self.settings.PromptWindow <= now.Sub(self.promptTimes[0]) {
		self.promptTimes = self.promptTimes[1:]
	}
	if self.settings.PromptMaxCount <= len(self.promptTimes) || now.Before(self.pausedUntil) {
		return PersonUnlockTooMany
	}
	asking.time = now
	self.promptTimes = append(self.promptTimes, now)
	self.asking = asking
	return ""
}

// The prompt of asking is off the screen.
func (self *PersonUnlockDesk) close(asking *personUnlockAsking) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.asking == asking {
		self.asking = nil
	}
	close(asking.gone)
}

// What asking came to, once its wait ended with err.
func (self *PersonUnlockDesk) outcome(ctx context.Context, promptCtx context.Context, asking *personUnlockAsking, err error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refusal := &PersonUnlockRefusal{Reason: PersonUnlockFailed, Err: err}
	switch {
	case asking.otherAsked:
		// not the person's doing, and nothing that wears them out: a program that only disturbs is held by PromptMaxCount
		return &PersonUnlockRefusal{Reason: PersonUnlockOtherAsked}
	case ctx.Err() != nil:
		asking.cancel = nil
		return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	case promptCtx.Err() != nil:
		asking.cancel = nil
		refusal = &PersonUnlockRefusal{Reason: PersonUnlockTimedOut}
	case err == nil:
		self.declineCount, self.asks = 0, true
		return nil
	default:
		errors.As(err, &refusal)
	}
	if at := slices.Index(self.promptTimes, asking.time); personUnlockNone[refusal.Reason] && 0 <= at {
		// this computer can't ask, so nobody saw a prompt
		self.promptTimes = slices.Delete(self.promptTimes, at, at+1)
	}
	switch refusal.Reason {
	case PersonUnlockDeclined, PersonUnlockTimedOut:
		self.asks = true
		self.declineCount += 1
		if self.settings.DeclineMaxCount <= self.declineCount {
			self.declineCount = 0
			self.pausedUntil = self.clock.Now().Add(self.settings.DeclinePause)
		}
	case PersonUnlockFailed:
		if refusal.Err != nil {
			self.log.Warningf("[unlock]the system's prompt failed: %s", refusal.Err)
		}
	}
	return refusal
}

// What LocalAuthentication's error codes come to (LAError.h). A code that is not here is the system's failure.
var personUnlockLaReasons = map[int64]PersonUnlockReason{
	// authenticationFailed, userCancel, userFallback
	-1: PersonUnlockDeclined,
	-2: PersonUnlockDeclined,
	-3: PersonUnlockDeclined,
	// systemCancel: the screen was locked or another program's dialog took over
	-4: PersonUnlockEnded,
	// passcodeNotSet
	-5: PersonUnlockNotSetUp,
	// appCancel and invalidContext: this process took the prompt back
	-9:  PersonUnlockEnded,
	-10: PersonUnlockEnded,
	// notInteractive
	-1004: PersonUnlockNoDisplay,
}

// The refusal for the code of an LAError, for whoever asks through LocalAuthentication: ur (cli/unlock_darwin.go) and the
// Mac app.
func PersonUnlockLaError(code int64) error {
	if reason, ok := personUnlockLaReasons[code]; ok {
		return &PersonUnlockRefusal{Reason: reason}
	}
	return &PersonUnlockRefusal{Reason: PersonUnlockFailed, Err: fmt.Errorf("LAError %d", code)}
}

// Whether sidecar still stands and nothing of it is locked: what a prompt was opened for may still be done.
func personUnlockStands(sidecar *Sidecar) bool {
	if sidecar == nil || sidecar.instance == nil || sidecar.isClosed() {
		return false
	}
	state, _ := sidecar.instance.State()
	return state == SidecarInstanceOpen
}

// ctx, ending too once personUnlockStands does not hold or done closes, nil for never, until end is called.
func personUnlockWhileOpen(ctx context.Context, sidecar *Sidecar, done <-chan struct{}) (open context.Context, end func()) {
	stands := func() bool {
		select {
		case <-done:
			return false
		default:
			return personUnlockStands(sidecar)
		}
	}
	open, cancel := context.WithCancel(ctx)
	var closed <-chan struct{}
	if sidecar.ctx != nil {
		closed = sidecar.ctx.Done()
	}
	var changed chan struct{}
	if sidecar.instance != nil {
		_, changed = sidecar.instance.State()
	}
	if !stands() {
		cancel()
	}
	go func() {
		defer cancel()
		for open.Err() == nil && stands() {
			select {
			case <-changed:
				_, changed = sidecar.instance.State()
			case <-closed:
				return
			case <-done:
				return
			case <-open.Done():
				return
			}
		}
	}()
	return open, cancel
}
