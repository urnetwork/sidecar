//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The computer's own unlock, asked for by ur daemon itself (§15.8, D-CORE-13; owner decision 1102): Touch ID, Windows
// Hello or the account's password, through whatever PersonUnlock cli/ sets for the system. It answers what a program's
// word cannot: the flag of a confirmed call is any same-user program's to send (owner decision 47), a system's unlock
// is not. Unlike the presence provider (daemon_presence.go) it needs no key registered, and it says to the person what
// they allow.
//
//	one prompt    the daemon shows one at a time. A second asking while one is open ends both, so a program that asks
//	              at the moment a person expects their own app's prompt gets nothing, and the person hears of it
//	one answer    an unlock answers the asking that is open and no other: nothing is kept that a later call could use
//	an end        a prompt ends with its caller, by PromptTimeout, and where the system takes prompts back it goes from
//	              the screen. One the system cannot take back is answered to nobody, and no other opens over it
//	a limit       PromptMaxCount prompts within PromptWindow, and none for DeclinePause once DeclineMaxCount in a row
//	              were turned down, so no program wears a person out by asking
//
// A system that would say yes without asking the person, one with nobody at its screen and one whose account has
// nothing to unlock with are refusals with a reason. There is no weaker way in their place.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// A PersonUnlock's refusal.
type PersonUnlockRefusal struct {
	Reason PersonUnlockReason
	// The system's own words for what failed, for the daemon's log, nil for none. They hold nothing of the prompt.
	Err error
}

// The reason alone.
func (self *PersonUnlockRefusal) Error() string {
	return "person unlock: " + string(self.Reason)
}

// The system's failure.
func (self *PersonUnlockRefusal) Unwrap() error {
	return self.Err
}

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
	// A link to another device of the person, whose agent sessions the app then opens and controls. Whoever asks keeps
	// the end that the prompt says.
	PersonUnlockDeviceLink PersonUnlockPurpose = "device_link"
)

// What the person is asked to allow. A login's purposes take Site and Account, one line each, and either may be empty.
type PersonUnlockPrompt struct {
	Purpose PersonUnlockPurpose
	Site    string
	Account string
	// PersonUnlockDeviceLink's: the device's name, which is another computer's text, and the eight hexadecimal digits
	// of its short id where another device of the person has that name, else empty.
	Device        string
	DeviceShortId string
}

// Whether text is eight lowercase hexadecimal digits, as a short id is.
func personUnlockShortId(text string) bool {
	return len(text) == 8 && strings.Trim(text, "0123456789abcdef") == ""
}

// The device as a prompt names it: "dana-laptop" in quotes, no quote inside them, its short id beside it.
func (self *PersonUnlockPrompt) device() string {
	name := "\"" + strings.ReplaceAll(mailSecretLine(self.Device), "\"", "?") + "\""
	if self.DeviceShortId != "" {
		name += " (" + self.DeviceShortId + ")"
	}
	return name
}

// The prompt in words, beginning small: the systems write it after the program's name, or as a sentence of its own.
func (self *PersonUnlockPrompt) Words() string {
	if self.Purpose == PersonUnlockDeviceLink {
		return "open and control agent sessions on " + self.device() + ". This lasts until the app closes, 12 hours at most"
	}
	words := "show a password"
	switch self.Purpose {
	case PersonUnlockCode:
		words = "show a one-time code"
	case PersonUnlockNotes:
		words = "show the notes, which hold old passwords,"
	case PersonUnlockPasskeyUse:
		words = "sign in with a passkey"
	case PersonUnlockPasskeyNew:
		words = "make a passkey"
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

// The prompt as whole sentences, for a system's dialog that shows a text of its own.
func (self *PersonUnlockPrompt) Sentences() string {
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

// Sets the computer's unlock, nil for none, which every asking then refuses: what cli/ sets at start.
func (self *Daemon) SetPersonUnlock(unlock PersonUnlock) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.personUnlock = unlock
}

// The computer's unlock, nil for none.
func (self *Daemon) PersonUnlock() PersonUnlock {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.personUnlock
}

// The daemon's one desk: whatever a method asks a person to unlock for, it is one prompt at a time and one limit.
func (self *Daemon) sharedUnlockDesk() *personUnlockDesk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unlockDesk == nil {
		self.unlockDesk = newPersonUnlockDesk(self.PersonUnlock, self.clock, self.log, nil)
	}
	return self.unlockDesk
}

// Asks the person at this computer to unlock for prompt: nil once they did, a *PersonUnlockRefusal otherwise. ctx ends
// it, so a handler gives one that ends with its caller's session too, and judges again after the answer what it judged
// before, since a prompt may stand for PromptTimeout. The unlock is for this asking alone.
func (self *Daemon) askPerson(ctx context.Context, prompt *PersonUnlockPrompt) error {
	return self.sharedUnlockDesk().ask(ctx, prompt)
}

// The daemon's process id as the system says it, 0 where it does not: who a terminal that shows the prompt itself shows
// it for.
func (self *DaemonClient) DaemonPid() int {
	return daemonPeerPid(self.conn)
}

// One prompt.
type personUnlockAsking struct {
	// ends the prompt's context
	cancel context.CancelFunc
	// another asking came meanwhile
	otherAsked bool
	// closed once its prompt is off the screen
	gone chan struct{}
}

// The prompts of one daemon: the file header's limits, over the unlock current answers at each asking.
type personUnlockDesk struct {
	unlock   func() PersonUnlock
	clock    Clock
	log      Logger
	settings *PersonUnlockSettings

	stateLock sync.Mutex
	// the prompt on the screen, whether or not anyone still waits for it
	asking *personUnlockAsking
	// when the last ones opened, the oldest first, as many as count
	promptTimes  []time.Time
	declineCount int
	pausedUntil  time.Time
}

// A desk over the unlock current answers; nil settings are DefaultPersonUnlockSettings.
func newPersonUnlockDesk(current func() PersonUnlock, clock Clock, log Logger, settings *PersonUnlockSettings) *personUnlockDesk {
	if settings == nil {
		settings = DefaultPersonUnlockSettings()
	}
	if log == nil {
		log = NewNoopLogger()
	}
	return &personUnlockDesk{unlock: current, clock: clockOrReal(clock), log: log, settings: settings}
}

// Asks the person to unlock for prompt: nil once they did, a *PersonUnlockRefusal otherwise.
func (self *personUnlockDesk) ask(ctx context.Context, prompt *PersonUnlockPrompt) error {
	refuse := func(reason PersonUnlockReason) error { return &PersonUnlockRefusal{Reason: reason} }
	unlock := self.unlock()
	if unlock == nil {
		return refuse(PersonUnlockUnsupported)
	}
	if ctx.Err() != nil {
		return refuse(PersonUnlockEnded)
	}
	if prompt.Purpose == PersonUnlockDeviceLink &&
		(mailSecretLine(prompt.Device) == "" || prompt.DeviceShortId != "" && !personUnlockShortId(prompt.DeviceShortId)) {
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
	resume := daemonPersonWait(ctx)
	go func() {
		// a system may keep its prompt past ctx, and until it is gone no other opens
		err := unlock.Unlock(promptCtx, prompt)
		self.close(asking)
		answered <- err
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
func (self *personUnlockDesk) open(asking *personUnlockAsking) PersonUnlockReason {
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
	self.promptTimes = append(self.promptTimes, now)
	self.asking = asking
	return ""
}

// The prompt of asking is off the screen.
func (self *personUnlockDesk) close(asking *personUnlockAsking) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.asking == asking {
		self.asking = nil
	}
	close(asking.gone)
}

// What asking came to, once its wait ended with err.
func (self *personUnlockDesk) outcome(ctx context.Context, promptCtx context.Context, asking *personUnlockAsking, err error) error {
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
		self.declineCount = 0
		return nil
	default:
		errors.As(err, &refusal)
	}
	switch refusal.Reason {
	case PersonUnlockDeclined, PersonUnlockTimedOut:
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
