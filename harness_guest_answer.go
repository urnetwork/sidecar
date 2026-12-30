//go:build !ios_extension && !sidecar_http

// What a session answered a teammate (owner decision 1513). The teammate gave it a task under a grant of their own
// (harness_guest_budget.go), and gets nothing of what comes of it by itself:
//
//	task      kept on this device before the session gets it, one for each grant. The next is taken once the person here
//	          decided about the answer to the one before, so that an answer always belongs to one task
//	answer    the session's last message of the turn, as text: no tool's output, no file and no thinking. This device's
//	          secrets are cut out of it as they are for every reader elsewhere. Work that goes on after the turn, a job's
//	          result, adds its own last message while the answer still waits
//	word      the person reads the whole text and sends it, or keeps it for good. What goes out is the very text whose
//	          digest their act names, so an answer that grew since is read again first
//	way       the teammate's device asks for it over its management link, which only the device with the grant can open
//	end       with the grant everything kept for it goes. An answer that wasn't sent by then never is
//
// Kept sealed in the network's store. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// The component, its directory in the network's store, and the class its files are sealed under.
	harnessGuestAnswersName = "guest-answers"
	harnessGuestTaskVersion = 1
	harnessGuestTaskSuffix  = ".json"
	// The longest answer that can be sent. The person reads all of it, and one line of the link carries it.
	harnessGuestAnswerByteCount = 256 * 1024
)

var (
	// The answer to the guest's last task waits for the person's word.
	errHarnessGuestBusy = errors.New("the last task of this teammate isn't done with")
	// The task isn't kept any more, or the person decided about its answer already.
	errHarnessGuestAnswerGone = errors.New("no such answer waits")
	// The answer isn't the one that was read, is too long, or nobody may get it any more.
	errHarnessGuestAnswerBlocked = errors.New("this answer can't be sent")
)

// A guest's newest task and what came of it, as its file keeps it.
type harnessGuestTask struct {
	Version int `json:"version"`
	// Names the task, and its answer.
	Id        Id           `json:"id"`
	Guest     harnessGuest `json:"guest"`
	Session   string       `json:"session"`
	Run       Id           `json:"run"`
	AtMillis  int64        `json:"at_millis"`
	Task      string       `json:"task"`
	Text      string       `json:"text,omitempty"`
	State     string       `json:"state"`
	EndMillis int64        `json:"end_millis,omitempty"`
	// A TeamAgentHeld* value.
	Held string `json:"held,omitempty"`
}

// Names the text that a person read.
func (self *harnessGuestTask) digest() string {
	digest := sha256.Sum256([]byte(self.Text))
	return hex.EncodeToString(digest[:])
}

// One device's kept tasks.
type harnessGuestAnswers struct {
	// The files' directory, read at each use: a locked network has none.
	store func() (SidecarStore, error)
	// text without this device's secrets; an error where it can't tell them.
	redact func(text string) (string, error)
	// Whether a guest's grant stands, and whether this device can tell now.
	grants func(guest harnessGuest, now time.Time) (stands bool, known bool)
	clock  Clock
	log    Logger
	// held across each read and write of the files
	lock sync.Mutex
}

// Gives every Sidecar the keeper of what its sessions answered teammates.
func init() {
	registerComputeComponent(harnessGuestAnswersName, newSidecarGuestAnswers, nil)
}

// The answers of sidecar's own sessions, kept in its store.
func newSidecarGuestAnswers(sidecar *Sidecar) (*harnessGuestAnswers, error) {
	return &harnessGuestAnswers{store: func() (SidecarStore, error) {
		return sidecar.LocalStore().Directory(harnessGuestAnswersName, harnessGuestAnswersName)
	}, redact: sidecar.redactedGuestAnswer, grants: sidecar.guestGrantStands, clock: clockOrReal(sidecar.clock), log: sidecar.log}, nil
}

// This Sidecar's.
func (self *Sidecar) guestAnswers() (*harnessGuestAnswers, error) {
	return sidecarComputeComponent[harnessGuestAnswers](self, harnessGuestAnswersName)
}

// A network that keeps what its sessions answer guests: the Sidecar's.
type harnessGuestAnswerNetwork interface {
	GuestAnswers() (*harnessGuestAnswers, error)
}

var _ harnessGuestAnswerNetwork = (*harnessSidecarNetwork)(nil)

// See harnessGuestAnswerNetwork.
func (self *harnessSidecarNetwork) GuestAnswers() (*harnessGuestAnswers, error) {
	return self.sidecar.guestAnswers()
}

// The file of a grant's task.
func harnessGuestTaskName(grant Id) string {
	return hex.EncodeToString(grant[:]) + harnessGuestTaskSuffix
}

// The kept task of a grant, nil for none.
func (self *harnessGuestAnswers) readWithLock(store SidecarStore, name string) (*harnessGuestTask, error) {
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	task := &harnessGuestTask{}
	if err := json.Unmarshal(content, task); err != nil {
		return nil, err
	}
	if task.Version != harnessGuestTaskVersion || harnessGuestTaskName(task.Guest.Grant) != name {
		return nil, ErrSidecarStoreFailed
	}
	return task, nil
}

// Writes a teammate's task to this device's sealed store, under its grant.
func (self *harnessGuestAnswers) writeWithLock(store SidecarStore, task *harnessGuestTask) error {
	content, err := json.Marshal(task)
	if err != nil {
		return err
	}
	writer, err := store.Create(harnessGuestTaskName(task.Guest.Grant))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// Keeps a guest's text before the session gets it. steers says that it comes into a turn that runs, where it adds to the
// task that is being worked on. The answer takes it back, for a text that the session then didn't take.
func (self *harnessGuestAnswers) begin(guest harnessGuest, session string, run Id, text string, steers bool) (func(), error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	before, err := self.readWithLock(store, harnessGuestTaskName(guest.Grant))
	if err != nil {
		return nil, err
	}
	if before != nil && before.State == TeamAgentAnswerWaiting {
		return nil, errHarnessGuestBusy
	}
	task := &harnessGuestTask{Version: harnessGuestTaskVersion, Id: NewId(), Guest: guest, Session: session, Run: run,
		AtMillis: self.now().UnixMilli(), Task: harnessShownText(text), State: TeamAgentAnswerWorking}
	if steers && before != nil && before.State == TeamAgentAnswerWorking && before.Run == run {
		task.Id, task.AtMillis, task.Task = before.Id, before.AtMillis, before.Task+"\n\n"+task.Task
	}
	if err := self.writeWithLock(store, task); err != nil {
		return nil, err
	}
	return func() { self.takeBack(task, before) }, nil
}

// Puts before back in task's place, unless something came of task meanwhile.
func (self *harnessGuestAnswers) takeBack(task *harnessGuestTask, before *harnessGuestTask) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err == nil {
		var held *harnessGuestTask
		if held, err = self.readWithLock(store, harnessGuestTaskName(task.Guest.Grant)); err == nil && held != nil && *held == *task {
			if before == nil {
				err = store.Remove(harnessGuestTaskName(task.Guest.Grant))
			} else {
				err = self.writeWithLock(store, before)
			}
		}
	}
	if err != nil {
		self.log.Warningf("[harness]a teammate's task that wasn't taken stays kept: %v", err)
	}
}

// What the session came to in a turn for guest: its last message, "" where the turn ended without an answer, and why it
// did nothing more. A turn for nobody's kept task is told to nobody.
func (self *harnessGuestAnswers) ended(guest harnessGuest, text string, held string) error {
	text = strings.TrimSpace(text)
	if text != "" {
		// secrets are looked for on both sides of the cleaning: a secret may hold a character that the cleaning takes
		// out, and something hidden between its letters keeps it from being found until then
		clean, err := self.redact(text)
		if err == nil {
			clean, err = self.redact(harnessShownText(clean))
		}
		if err != nil {
			// without this device's secrets nothing can be cut out, so there is no answer
			self.log.Warningf("[harness]an answer to a teammate wasn't kept: %v", err)
			clean = ""
		}
		text = strings.TrimSpace(clean)
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	task, err := self.readWithLock(store, harnessGuestTaskName(guest.Grant))
	if err != nil || task == nil {
		return err
	}
	switch task.State {
	case TeamAgentAnswerWorking, TeamAgentAnswerNone:
		task.Text, task.State = text, TeamAgentAnswerWaiting
		if text == "" {
			task.State = TeamAgentAnswerNone
		}
	case TeamAgentAnswerWaiting:
		if text != "" {
			task.Text += "\n\n" + text
		}
	default:
		// the person decided already
		return nil
	}
	if held == TeamAgentHeldTool && text != "" {
		// it went on without that tool, and its answer says so
		held = ""
	}
	task.Held, task.EndMillis = held, self.now().UnixMilli()
	return self.writeWithLock(store, task)
}

// text without this device's secrets, as every reader elsewhere gets it.
func (self *Sidecar) redactedGuestAnswer(text string) (string, error) {
	spool, err := self.Spool()
	if err != nil {
		return "", err
	}
	secrets, err := self.SecretMatcher()
	if err != nil {
		return "", err
	}
	if spool == nil || spool.Redactor() == nil || secrets == nil {
		return "", ErrSidecarStoreLocked
	}
	if secrets.Matches([]byte(text)) {
		return "[redacted]", nil
	}
	clean, _ := spool.Redactor().Redact([]byte(text))
	return string(clean), nil
}

// The most empty lines in a row that a shown text keeps.
const harnessShownEmptyLines = 2

// text with nothing in it that the person who reads it doesn't see: without the characters that an approval shows only by
// their numbers (approvalUntrustedEscaped) but a line feed and a tab, with every blank as a plain one, with none at a
// line's end, and with two empty lines in a row at most. Whoever writes a text for somebody else to pass on could hide
// another one in those, or far below.
func harnessShownText(text string) string {
	lines := strings.Split(strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case approvalUntrustedEscaped(r):
			return -1
		case unicode.Is(unicode.Zs, r):
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "")), "\n")
	shown, empty := lines[:0], 0
	for _, line := range lines {
		if line = strings.TrimRight(line, " \t"); line != "" {
			empty = 0
		} else if empty++; harnessShownEmptyLines < empty {
			continue
		}
		shown = append(shown, line)
	}
	return strings.Join(shown, "\n")
}

// The time by the keeper's clock.
func (self *harnessGuestAnswers) now() time.Time {
	return self.clock.Now()
}

// The newest task of a grant, nil for none.
func (self *harnessGuestAnswers) of(grant Id) (*harnessGuestTask, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	return self.readWithLock(store, harnessGuestTaskName(grant))
}

// The answers that wait for the person's word, the oldest first. What was kept for a grant that is over goes.
func (self *harnessGuestAnswers) waiting() ([]*harnessGuestTask, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	entries, err := store.List("")
	if err != nil {
		return nil, err
	}
	tasks := []*harnessGuestTask{}
	for _, entry := range entries {
		task, err := self.readWithLock(store, entry.Name)
		if err != nil {
			self.log.Warningf("[harness]a teammate's kept task doesn't read: %v", err)
			continue
		}
		if task == nil {
			continue
		}
		stands, known := self.stands(task.Guest)
		if known && !stands {
			if err := store.Remove(entry.Name); err != nil {
				return nil, err
			}
		} else if stands && task.State == TeamAgentAnswerWaiting {
			tasks = append(tasks, task)
		}
	}
	slices.SortFunc(tasks, func(a, b *harnessGuestTask) int { return cmp.Or(cmp.Compare(a.AtMillis, b.AtMillis), a.Id.Cmp(b.Id)) })
	return tasks, nil
}

// Whether the guest's grant stands, and whether this device can tell now.
func (self *harnessGuestAnswers) stands(guest harnessGuest) (stands bool, known bool) {
	now := self.now()
	if !now.Before(time.UnixMilli(guest.EndsMs)) {
		return false, true
	}
	return self.grants(guest, now)
}

// See harnessGuestAnswers.grants: by the policy that stands here.
func (self *Sidecar) guestGrantStands(guest harnessGuest, now time.Time) (stands bool, known bool) {
	identity, state := self.Identity(), self.agentGrantState()
	if identity == nil || state == nil {
		return false, false
	}
	return state.guestStands(guest, identity.SidecarId, now), true
}

// The policy that stands now, nil where this device hasn't read one.
func (self *Sidecar) agentGrantState() *AclState {
	state, err := self.verifiedConfigState()
	if err != nil || state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil || !acl.HasDocument() {
		return nil
	}
	return acl
}

// The person's word on an answer: send lets the guest's device have the text of that digest, else nobody gets it.
func (self *harnessGuestAnswers) decide(answerId Id, send bool, digest string) error {
	waiting, err := self.waiting()
	if err != nil {
		return err
	}
	at := slices.IndexFunc(waiting, func(task *harnessGuestTask) bool { return task.Id == answerId })
	if at < 0 {
		return errHarnessGuestAnswerGone
	}
	grant := waiting[at].Guest.Grant
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	task, err := self.readWithLock(store, harnessGuestTaskName(grant))
	if err != nil {
		return err
	}
	if task == nil || task.Id != answerId || task.State != TeamAgentAnswerWaiting {
		return errHarnessGuestAnswerGone
	}
	if !send {
		task.State, task.Text = TeamAgentAnswerNotSent, ""
		return self.writeWithLock(store, task)
	}
	if stands, _ := self.stands(task.Guest); !stands || task.digest() != digest || harnessGuestAnswerByteCount < len(task.Text) {
		return errHarnessGuestAnswerBlocked
	}
	task.State = TeamAgentAnswerSent
	return self.writeWithLock(store, task)
}

// Why the agent does nothing more for its guests, a TeamAgentHeld* value; the first reason of a turn stays.
func (self *harnessAgent) holdGuests(reason string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.guests) != 0 && self.guestsHeld == "" {
		self.guestsHeld = reason
	}
}

// Keeps what the turn that just ended came to for each guest it was for. Only the session's lead agent answers.
func (self *harnessAgent) keepGuestAnswer(stopReason string) {
	if self.parent != nil || stopReason == HarnessStopBackgrounded {
		return
	}
	work := self.currentWork()
	network, ok := self.harness.network.(harnessGuestAnswerNetwork)
	if len(work.guests) == 0 || !ok {
		return
	}
	self.stateLock.Lock()
	message, held := self.lastMessage, self.guestsHeld
	self.stateLock.Unlock()
	text := ""
	if message != nil && (stopReason == HarnessStopEnded || stopReason == HarnessStopCheckFailed) {
		text = message.Text()
	}
	answers, err := network.GuestAnswers()
	for _, guest := range work.guests {
		if err == nil && guest.Agent == self.id {
			err = answers.ended(guest, text, held)
		}
	}
	if err != nil {
		self.harness.log.Warningf("[harness]what a teammate's task came to wasn't kept: %v", err)
	}
}

// Whether the agent works for the guest of that grant now, a turn that waits for something among it.
func (self *harnessAgent) worksFor(grant Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.closed && (self.running || self.paused != nil) &&
		slices.ContainsFunc(self.guests, func(guest harnessGuest) bool { return guest.Grant == grant })
}

// What the guest under grant is told of the session beside whether it works, nil where nothing can be read here. agent is
// nil for a session that isn't open.
func (self *harnessGuestAnswers) told(grant *aclAgentGrant, device Id, agent *harnessAgent) *HarnessGuestState {
	guest := harnessGuestWork(grant, device).guests[0]
	task, err := self.of(guest.Grant)
	if err != nil {
		return nil
	}
	works := agent != nil && agent.worksFor(guest.Grant)
	told := &HarnessGuestState{Ready: agent != nil && !agent.Running() && !works}
	if task == nil {
		return told
	}
	told.Task, told.State, told.Held = task.Id, task.State, task.Held
	switch task.State {
	case TeamAgentAnswerWorking:
		if !works {
			// the session was closed or its device started again in the middle, and nothing goes on
			told.State = TeamAgentAnswerNone
		}
	case TeamAgentAnswerWaiting:
		told.Ready = false
	case TeamAgentAnswerSent:
		told.Text = task.Text
	}
	return told
}

// The address that the network's config gives the person whose device it is, "" for none.
func (self *Sidecar) deviceMemberName(device Id) string {
	state, err := self.verifiedConfigState()
	if err != nil || state == nil {
		return ""
	}
	return self.computeConfigMemberEmails()[state.memberIdOf(device)]
}
