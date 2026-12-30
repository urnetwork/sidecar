// ur-unlock: the one part of URnetwork's desktop packages for Linux that ur needs root for (§15.8; owner decision
// 1102). polkit shows a text of the asker's in its password prompt only for root, so ur, which runs as the person,
// cannot say there which saved login it wants to show, or to which device it links. This program asks polkit for it and
// answers yes, no, or why nobody was asked. It never sees a password: the desktop's own dialog takes it and polkit
// checks it.
//
//	the ask      Ask(purpose, name, detail) on the system bus. purpose is one of actions: a saved login's password,
//	             code, notes, passkey (a sign-in with it), passkey_new, or the login's own end, login_end with its
//	             address and login_trash without, whose name is the site and detail the account, or device_link,
//	             whose name is the device's and detail its short id or empty, or a request's: approve, approve_lasting,
//	             approve_key, approve_start, each also with _outside, or mail_receive, whose name is what the request
//	             does and detail its code, a space and the agent's name or nothing, or one of ur's keys': first_pass,
//	             which takes neither, or recovery_code, whose name is the network's, or device_admit, another device let
//	             into the network, whose detail is how the number that the person compared begins, two groups of five
//	             digits, or the device's short id, or key_add, this computer's first approval key there, whose name is
//	             the network's, or auth_key, a key that lets devices in there without asking anybody, whose name is the
//	             network's and detail how many devices, or takeout or takeout_logins, whose name is the network's and
//	             detail the folder's path, or a web page's: fill_password, fill_code, fill_passkey, fill_passkey_new or
//	             fill_address, whose name is the site and detail the browser, a bar and the account or nothing, or
//	             browser_pair, whose name is the network's and detail the number that the browser shows, a space and the
//	             browser, or private_value, also with _outside, one value that the person gives to an agent's one call,
//	             whose name is where it goes and detail the value's name, a bar and the agent's name or nothing, or
//	             enclave_root, a login as root in a cloud computer of the person's, whose name is the cloud computer's
//	             and detail the network's name, a bar and what the login does there.
//	             The caller is who the bus says it is, never who the message says, and polkit asks that
//	             caller's own user for that user's own password (auth_self, kept for no later ask)
//	the text     name and detail alone, cleaned and cut (clean), and a short id or a code only as one: the words around
//	             them are the policy file's
//	an end       a caller that leaves the bus takes its prompt with it, which polkit sees to, and AskTimeout ends any
//	one each     a user has one prompt open here at a time, so no program of one user keeps another's from opening
//	nothing else no option, no file, no state that outlives an ask, no log. The bus starts it, and it ends IdleTimeout
//	             after its last ask
//
// It runs as ur-unlock.service, which takes every capability and everything it does not need from it.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/godbus/dbus/v5"
)

const (
	// The system bus where polkitd and every desktop have it, whatever the environment says.
	systemBusAddress = "unix:path=/run/dbus/system_bus_socket"

	// The bus name, which the bus lets root alone own, its one object and its interface.
	unlockName = "network.ur.Unlock1"
	unlockPath = "/network/ur/Unlock1"

	// How long a prompt stands, longer than ur's own wait for one, and how long the program stays with nothing to do.
	askTimeout  = 3 * time.Minute
	idleTimeout = 20 * time.Second

	// How long polkit gets to answer that it took a prompt back. One that hangs holds nobody's turn longer.
	cancelTimeout = 5 * time.Second

	// The most characters of a site, an account or a device's name that a prompt shows.
	textMaxCount = 80
	// The most of what a request does, which holds two names at most, and of a folder's path.
	actMaxCount = 400

	polkitName      = "org.freedesktop.PolicyKit1"
	polkitPath      = "/org/freedesktop/PolicyKit1/Authority"
	polkitInterface = "org.freedesktop.PolicyKit1.Authority"
	// AllowUserInteraction of CheckAuthorization's flags.
	polkitAsk uint32 = 1
)

// What Ask answers.
const (
	// The person gave their password, just now and for this ask.
	answerYes = "yes"
	answerNo  = "no"
	// Nothing in the person's session shows polkit's prompts, or the computer has no polkit.
	answerNoAgent = "no_agent"
	// This system's rules allow it without asking the person, which proves nothing.
	answerNeverAsks = "never_asks"
	// A prompt of this user's is open.
	answerBusy = "busy"
	// polkit failed.
	answerFailed = "failed"
)

// A link to another device of the person. Every other purpose is a saved login's.
const purposeDeviceLink = "device_link"

// A login as root in a cloud computer of the person's.
const purposeEnclaveRoot = "enclave_root"

// The first pass over all of ur's keys on this computer, a recovery code of a network, another device let into one, this
// computer's first approval key there, a key that lets devices into one, a network's first set-up, the move of its storage to URnetwork, and going on without
// the device that did the moving, also with folders that are given up.
const (
	purposeFirstPass          = "first_pass"
	purposeRecoveryCode       = "recovery_code"
	purposeDeviceAdmit        = "device_admit"
	purposeKeyAdd             = "key_add"
	purposeAuthKey            = "auth_key"
	purposeNetworkStart       = "network_start"
	purposeStorageMove        = "storage_move"
	purposeStorageHome        = "storage_home"
	purposeStorageMoveWithout = "storage_move_without"
	purposeStorageMoveLeave   = "storage_move_leave"
	// The logins and the mail that a removed device had deleted, deleted for good.
	purposeRemovedDelete = "removed_delete"
	// A readable copy of everything into a folder, and one with the saved logins.
	purposeTakeout       = "takeout"
	purposeTakeoutLogins = "takeout_logins"
	// One use of a login in a web page, and a browser that may ask for those.
	purposeFillPassword   = "fill_password"
	purposeFillCode       = "fill_code"
	purposeFillPasskey    = "fill_passkey"
	purposeFillPasskeyNew = "fill_passkey_new"
	purposeFillAddress    = "fill_address"
	purposeBrowserPair    = "browser_pair"
	// One private value that an agent asked for, for one use.
	purposePrivateValue        = "private_value"
	purposePrivateValueOutside = "private_value_outside"
)

// The purposes, each with its action in network.ur.unlock.policy, whose message has the words.
var actions = map[string]string{
	"password":        "network.ur.unlock.password",
	"code":            "network.ur.unlock.code",
	"notes":           "network.ur.unlock.notes",
	"passkey":         "network.ur.unlock.passkey",
	"passkey_new":     "network.ur.unlock.passkey-new",
	"login_end":       "network.ur.unlock.login-end",
	"login_trash":     "network.ur.unlock.login-trash",
	purposeDeviceLink: "network.ur.unlock.device-link",

	purposeEnclaveRoot: "network.ur.unlock.enclave-root",

	"approve":         "network.ur.unlock.approve",
	"approve_outside": "network.ur.unlock.approve-outside",
	"mail_receive":    "network.ur.unlock.mail-receive",

	"approve_lasting":         "network.ur.unlock.approve-lasting",
	"approve_lasting_outside": "network.ur.unlock.approve-lasting-outside",
	"approve_key":             "network.ur.unlock.approve-key",
	"approve_key_outside":     "network.ur.unlock.approve-key-outside",
	"approve_start":           "network.ur.unlock.approve-start",
	"approve_start_outside":   "network.ur.unlock.approve-start-outside",

	purposeFirstPass:    "network.ur.unlock.first-pass",
	purposeRecoveryCode: "network.ur.unlock.recovery-code",
	purposeDeviceAdmit:  "network.ur.unlock.device-admit",
	purposeKeyAdd:       "network.ur.unlock.key-add",
	purposeAuthKey:      "network.ur.unlock.auth-key",
	purposeNetworkStart: "network.ur.unlock.network-start",

	purposeStorageMove:        "network.ur.unlock.storage-move",
	purposeStorageHome:        "network.ur.unlock.storage-home",
	purposeStorageMoveWithout: "network.ur.unlock.storage-move-without",
	purposeStorageMoveLeave:   "network.ur.unlock.storage-move-leave",
	purposeRemovedDelete:      "network.ur.unlock.removed-delete",

	purposeTakeout:       "network.ur.unlock.takeout",
	purposeTakeoutLogins: "network.ur.unlock.takeout-logins",

	purposeFillPassword:   "network.ur.unlock.fill-password",
	purposeFillCode:       "network.ur.unlock.fill-code",
	purposeFillPasskey:    "network.ur.unlock.fill-passkey",
	purposeFillPasskeyNew: "network.ur.unlock.fill-passkey-new",
	purposeFillAddress:    "network.ur.unlock.fill-address",
	purposeBrowserPair:    "network.ur.unlock.browser-pair",

	purposePrivateValue:        "network.ur.unlock.private-value",
	purposePrivateValueOutside: "network.ur.unlock.private-value-outside",
}

// The purposes that are a request's.
var requestPurposes = map[string]bool{
	"approve": true, "approve_outside": true, "approve_lasting": true, "approve_lasting_outside": true, "approve_key": true, "approve_key_outside": true,
	"approve_start": true, "approve_start_outside": true, "mail_receive": true,
}

// polkit's answer (CheckAuthorization).
type polkitResult struct {
	IsAuthorized bool
	IsChallenge  bool
	Details      map[string]string
}

// The object on the bus.
type unlocker struct {
	// CheckAuthorization for the caller of that bus name, with flags; the prompt goes when ctx ends, and the call
	// returns soon after it.
	check func(ctx context.Context, caller string, action string, details map[string]string, flags uint32) (*polkitResult, error)
	// The user of a bus name, as the bus says.
	user func(caller string) (uint32, error)

	stateLock sync.Mutex
	// the users with a prompt open
	open map[uint32]bool
	// gets a value at each ask's end
	ended chan struct{}
}

// Asks the caller's user for their password, for purpose and what name and detail say.
func (self *unlocker) Ask(purpose string, name string, detail string, caller dbus.Sender) (string, *dbus.Error) {
	action, ok := actions[purpose]
	if !ok {
		return answerFailed, nil
	}
	details := map[string]string{"login": login(name, detail)}
	if purpose == purposeDeviceLink {
		if !says(name) || detail != "" && !isShortId(detail) {
			return answerFailed, nil
		}
		details = map[string]string{"device": device(name, detail)}
	}
	if requestPurposes[purpose] {
		code, agent, _ := strings.Cut(detail, " ")
		if !says(name) || !isCode(code) {
			return answerFailed, nil
		}
		details = map[string]string{"act": cleanTo(name, actMaxCount), "asker": asker(agent), "code": code}
	}
	switch purpose {
	case purposeFirstPass:
		if name != "" || detail != "" {
			return answerFailed, nil
		}
		details = map[string]string{}
	case purposeRecoveryCode, purposeNetworkStart, purposeStorageMove, purposeStorageHome, purposeKeyAdd:
		if !says(name) || detail != "" {
			return answerFailed, nil
		}
		details = map[string]string{"network": quoted(name)}
	case purposeEnclaveRoot:
		network, does, _ := strings.Cut(detail, "|")
		if !says(name) || !says(network) || !says(does) || actMaxCount < len([]rune(does)) {
			return answerFailed, nil
		}
		details = map[string]string{"computer": quoted(name), "network": quoted(network), "act": cleanTo(does, actMaxCount)}
	case purposeAuthKey:
		if !says(name) || !isCount(detail) {
			return answerFailed, nil
		}
		devices := detail + " devices"
		if detail == "1" {
			devices = "1 device"
		}
		details = map[string]string{"network": quoted(name), "devices": devices}
	case purposeDeviceAdmit:
		mark := ""
		switch {
		case isNumber(detail):
			mark = "number begins " + detail
		case isShortId(detail):
			mark = "ID begins " + detail
		}
		if !says(name) || mark == "" {
			return answerFailed, nil
		}
		details = map[string]string{"network": quoted(name), "mark": mark}
	case purposeStorageMoveWithout, purposeRemovedDelete:
		if !says(name) || detail != "" {
			return answerFailed, nil
		}
		details = map[string]string{"device": quoted(name)}
	case purposeTakeout, purposeTakeoutLogins:
		if !says(name) || !says(detail) {
			return answerFailed, nil
		}
		details = map[string]string{"network": quoted(name), "folder": quotedTo(detail, actMaxCount)}
	case purposeFillPassword, purposeFillCode, purposeFillPasskey, purposeFillPasskeyNew, purposeFillAddress:
		browser, account, _ := strings.Cut(detail, "|")
		if !says(name) || !says(browser) {
			return answerFailed, nil
		}
		details = map[string]string{"login": login(name, account), "browser": clean(browser)}
	case purposeBrowserPair:
		number, browser := detail[:min(browserNumberByteCount, len(detail))], detail[min(browserNumberByteCount+1, len(detail)):]
		if !says(name) || !isBrowserNumber(number) || !says(browser) {
			return answerFailed, nil
		}
		details = map[string]string{"network": quoted(name), "browser": clean(browser), "code": number}
	case purposePrivateValue, purposePrivateValueOutside:
		value, agent, _ := strings.Cut(detail, "|")
		if !says(name) || !says(value) || actMaxCount < len([]rune(name)) {
			// a destination that is cut could pass for another
			return answerFailed, nil
		}
		details = map[string]string{"destination": cleanTo(name, actMaxCount), "value": quoted(value), "asker": asker(agent)}
	case purposeStorageMoveLeave:
		if !says(name) || !says(detail) {
			return answerFailed, nil
		}
		details = map[string]string{"device": quoted(name), "folders": cleanTo(detail, actMaxCount)}
	}
	user, err := self.user(string(caller))
	if err != nil {
		return answerFailed, nil
	}
	if !self.begin(user) {
		return answerBusy, nil
	}
	defer self.end(user)
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	defer cancel()
	var absent dbus.Error
	// a yes before anyone was asked is not the person's
	result, err := self.check(ctx, string(caller), action, nil, 0)
	switch {
	case errors.As(err, &absent) && absent.Name == "org.freedesktop.DBus.Error.ServiceUnknown":
		// a server without polkit, which the packages do without: nothing here could ever ask
		return answerNoAgent, nil
	case err != nil:
		return answerFailed, nil
	case result.IsAuthorized:
		return answerNeverAsks, nil
	case !result.IsChallenge:
		return answerNo, nil
	}
	result, err = self.check(ctx, string(caller), action, details, polkitAsk)
	switch {
	case err != nil:
		return answerFailed, nil
	case result.IsAuthorized:
		return answerYes, nil
	case result.IsChallenge:
		return answerNoAgent, nil
	}
	return answerNo, nil
}

// Takes user's one prompt, false when it is taken.
func (self *unlocker) begin(user uint32) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.open[user] {
		return false
	}
	self.open[user] = true
	return true
}

// Gives user's prompt back.
func (self *unlocker) end(user uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.open, user)
	select {
	case self.ended <- struct{}{}:
	default:
	}
}

// Whether no prompt is open.
func (self *unlocker) idle() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.open) == 0
}

// The login as the prompt names it: "shop.example (ada)", or the one of the two there is.
func login(site string, account string) string {
	site, account = clean(site), clean(account)
	switch {
	case site != "" && account != "":
		return site + " (" + account + ")"
	case site != "":
		return site
	case account != "":
		return account
	}
	return "?"
}

// The device as the prompt names it: "dana-laptop" in quotes, no quote inside them, and its short id beside it where the
// person has another of that name.
func device(name string, shortId string) string {
	name = quoted(name)
	if shortId != "" {
		name += " (" + shortId + ")"
	}
	return name
}

// name as the prompt has it, cleaned and in quotes that it cannot close.
func quoted(name string) string {
	return quotedTo(name, textMaxCount)
}

// quoted of at most maxCount characters.
func quotedTo(name string, maxCount int) string {
	return "\"" + strings.ReplaceAll(cleanTo(name, maxCount), "\"", "?") + "\""
}

// Who asks for a request, as the prompt names them: the agent in quotes, no quote inside them.
func asker(agent string) string {
	agent = strings.ReplaceAll(clean(agent), "\"", "?")
	if agent == "" {
		return "asked for on this computer"
	}
	return "for the agent \"" + agent + "\" on this computer"
}

// Whether text is a request's code: six of the capital letters and digits.
func isCode(text string) bool {
	return len(text) == 6 && strings.Trim(text, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == ""
}

// The number that a browser shows: two groups of three digits.
const browserNumberByteCount = 7

// Whether text is such a number.
func isBrowserNumber(text string) bool {
	first, second, _ := strings.Cut(text, " ")
	return len(first) == 3 && len(second) == 3 && strings.Trim(first+second, "0123456789") == ""
}

// Whether text is a short id: eight lowercase hexadecimal digits.
func isShortId(text string) bool {
	return len(text) == 8 && strings.Trim(text, "0123456789abcdef") == ""
}

// Whether text is a count of devices from 1 on: at most ten digits, and no zero before them.
func isCount(text string) bool {
	return 0 < len(text) && len(text) <= 10 && text[0] != '0' && strings.Trim(text, "0123456789") == ""
}

// Whether text is how a number that a person compares begins: two groups of five digits.
func isNumber(text string) bool {
	first, second, _ := strings.Cut(text, " ")
	return len(first) == 5 && len(second) == 5 && strings.Trim(first+second, "0123456789") == ""
}

// Whether text has anything a person can read. What clean makes of the rest is question marks, which name nothing.
func says(text string) bool {
	return strings.ContainsFunc(text, func(r rune) bool { return r != ' ' && r != unicode.ReplacementChar && unicode.IsPrint(r) })
}

// text on one line of at most textMaxCount characters. A character that shows nothing, ends the line, turns the
// direction of the text around it or is markup to a dialog that reads any is shown as "?", so none goes unseen.
func clean(text string) string {
	return cleanTo(text, textMaxCount)
}

// clean of at most maxCount characters.
func cleanTo(text string, maxCount int) string {
	out := &strings.Builder{}
	count := 0
	for _, r := range text {
		if count == maxCount {
			return strings.TrimSpace(out.String()) + "…"
		}
		count += 1
		switch {
		case r == ' ':
		case r == unicode.ReplacementChar, !unicode.IsPrint(r), strings.ContainsRune("<>&$", r):
			r = '?'
		}
		out.WriteRune(r)
	}
	return strings.TrimSpace(out.String())
}

// polkit's CheckAuthorization over conn, and its CancelCheckAuthorization, waited for as long as cancelTimeout.
func polkitCheck(conn *dbus.Conn, cancelTimeout time.Duration) func(ctx context.Context, caller string, action string, details map[string]string, flags uint32) (*polkitResult, error) {
	type subject struct {
		Kind    string
		Details map[string]dbus.Variant
	}
	var count uint64
	countLock := sync.Mutex{}
	polkit := conn.Object(polkitName, polkitPath)
	return func(ctx context.Context, caller string, action string, details map[string]string, flags uint32) (*polkitResult, error) {
		countLock.Lock()
		count += 1
		id := fmt.Sprint(count)
		countLock.Unlock()
		if details == nil {
			details = map[string]string{}
		}
		result := &polkitResult{}
		err := polkit.CallWithContext(ctx, polkitInterface+".CheckAuthorization", 0,
			subject{Kind: "system-bus-name", Details: map[string]dbus.Variant{"name": dbus.MakeVariant(caller)}},
			action, details, flags, id).Store(result)
		if ctx.Err() != nil {
			cancelCtx, cancel := context.WithTimeout(context.Background(), cancelTimeout)
			defer cancel()
			polkit.CallWithContext(cancelCtx, polkitInterface+".CancelCheckAuthorization", 0, id)
		}
		return result, err
	}
}

// Serves until idleTimeout has passed with nothing asked.
func run() error {
	conn, err := dbus.Connect(systemBusAddress)
	if err != nil {
		return err
	}
	defer conn.Close()
	self := &unlocker{
		check: polkitCheck(conn, cancelTimeout),
		user: func(caller string) (uint32, error) {
			var user uint32
			err := conn.BusObject().Call("org.freedesktop.DBus.GetConnectionUnixUser", 0, caller).Store(&user)
			return user, err
		},
		open:  map[uint32]bool{},
		ended: make(chan struct{}, 1),
	}
	if err := conn.Export(self, unlockPath, unlockName); err != nil {
		return err
	}
	reply, err := conn.RequestName(unlockName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return err
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("%s is taken", unlockName)
	}
	for {
		select {
		case <-self.ended:
			continue
		case <-conn.Context().Done():
			return conn.Context().Err()
		case <-time.After(idleTimeout):
		}
		if self.idle() {
			// The connection closes and the name goes with it. An ask that comes at this very moment ends in the bus's
			// error, which ur shows as a prompt that failed, never as a yes. The next one starts the program again.
			return nil
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ur-unlock:", err)
		os.Exit(1)
	}
}
