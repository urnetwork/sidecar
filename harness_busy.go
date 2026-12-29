//go:build !ios_extension && !sidecar_http

// Admission for runs sent to busy attached sessions (§34.11). The local
// harness adapter supplies trusted session facts. An incoming run cannot
// claim a wider permission set or independent read-only enforcement.

package sidecar

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// The sender's instruction when the requested attached session is occupied.
type HarnessWhenBusy string

const (
	HarnessWhenBusyAuto  HarnessWhenBusy = "auto"
	HarnessWhenBusyNew   HarnessWhenBusy = "new_session"
	HarnessWhenBusyQueue HarnessWhenBusy = "queue"
)

// Why a run queued whose harness no second session can be started of, whatever
// its sender picked. Its card offers no switch.
const harnessQueuedNoStart = "queued: this harness can't start another session"

// Why Auto queued a run: it goes on with work under way, or would write where
// that work may.
const (
	harnessQueuedContinues  = "queued: it continues the current work"
	harnessQueuedSameFolder = "queued: it would write in the same folder"
)

var (
	ErrHarnessBusyChoice       = errors.New("when_busy must be auto, new_session or queue")
	ErrHarnessSessionQueueFull = errors.New("the connected harness's queue is full")
	ErrHarnessBusyRequest      = errors.New("this run is unknown, already started or already offered")
)

// Parse the terminal's --when-busy new spelling at its boundary.
func ParseHarnessWhenBusy(value string) (HarnessWhenBusy, error) {
	switch value {
	case "", "auto":
		return HarnessWhenBusyAuto, nil
	case "new":
		return HarnessWhenBusyNew, nil
	case "queue":
		return HarnessWhenBusyQueue, nil
	}
	return "", ErrHarnessBusyChoice
}

// Trusted capabilities of one attachment and the activity already in it.
// CanStart requires a documented same-harness start under the same login,
// plan and permission ceiling. CanPrompt means a prompt is visible to a
// person or relayable to the asker.
type HarnessSessionFacts struct {
	Session     string
	Busy        bool
	Thread      Id
	Program     Id
	Directory   string
	CanStart    bool
	CanPrompt   bool
	CanReadOnly bool
}

// The requested work. Program and Thread are authenticated identities.
type HarnessSessionRequest struct {
	Id        Id
	Thread    Id
	Program   Id
	FollowUp  bool
	Directory string
	ReadOnly  bool
	WhenBusy  HarnessWhenBusy
	// The open session can't take the run as its sender asked for it: it works
	// in another folder, or only reads and the session may write. It runs in a
	// session of its own, or not at all.
	Apart bool
}

// Whether the harness can start another session for what request needs.
func (self *HarnessSessionFacts) starts(request HarnessSessionRequest) bool {
	return self.CanStart && self.CanPrompt && (!request.ReadOnly || self.CanReadOnly)
}

// A card's disposition. A reservation counts toward the device limit until
// it starts and finishes, is withdrawn or is returned to the queue.
type HarnessSessionDecision struct {
	Id         Id     `json:"id"`
	Queued     bool   `json:"queued,omitempty"`
	NewSession bool   `json:"new_session,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
	Reason     string `json:"reason"`
}

// One queued or assigned run, bound to its original attachment.
type harnessSessionReservation struct {
	request  HarnessSessionRequest
	session  string
	decision HarnessSessionDecision
	started  bool
	// The folder it works in, as the queue compares it.
	folder *harnessFolder
	// Why the run would start a session of its own, in the words its card says.
	why string
	// Only the sessions this device started for runs hold it back, by their count
	// or by their work, so the end of one starts it.
	extras bool
}

// Share one across every attachment on the device. A caller takes the
// reservation just before dispatch. Until then the person can change it.
type HarnessSessionQueue struct {
	stateLock    sync.Mutex
	extraLimit   int
	queueLimit   int
	extra        int
	reservations map[Id]*harnessSessionReservation
	active       map[string]Id
	waiting      map[string][]Id
}

// Use the device's limits across every attachment.
func NewHarnessSessionQueue(settings *HarnessSettings) *HarnessSessionQueue {
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	return &HarnessSessionQueue{extraLimit: settings.ExtraSessionCount, queueLimit: settings.SessionQueueCount,
		reservations: map[Id]*harnessSessionReservation{}, active: map[string]Id{}, waiting: map[string][]Id{}}
}

// One folder as two runs' work is told apart by it, its links resolved. It is
// read before the queue is locked, since a hook waits on that lock.
type harnessFolder struct {
	path string
	info os.FileInfo
}

// The folder as it is now, nil where it can't be resolved.
func newHarnessFolder(directory string) *harnessFolder {
	if !filepath.IsAbs(directory) {
		return nil
	}
	path, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return nil
	}
	return &harnessFolder{path: strings.ToLower(path), info: info}
}

// Whether work in the two folders is disjoint. An unresolved directory, a
// parent, a descendant or a case-only difference cannot prove it.
func (self *harnessFolder) apart(other *harnessFolder) bool {
	if self == nil || other == nil || os.SameFile(self.info, other.info) {
		return false
	}
	outside := func(parent, child string) bool {
		relative, err := filepath.Rel(parent, child)
		return err == nil && strings.HasPrefix(relative, ".."+string(filepath.Separator))
	}
	return outside(self.path, other.path) && outside(other.path, self.path)
}

// Why a run starts a session of its own: what sets it apart from the busy
// session's work, or its sender's pick.
func harnessNewSessionWhy(request HarnessSessionRequest, separate bool) string {
	why := "the sender chose a new session"
	switch {
	case request.WhenBusy == HarnessWhenBusyNew:
	case request.ReadOnly:
		why = "it only reads"
	case separate || request.Apart:
		why = "it works in another folder"
	}
	return "started in a new session: " + why
}

// What a run left to Auto would collide with in the sessions this device
// started for runs, in its card's words, empty for nothing: one of them is as
// busy as the session it was started beside (§34.11). A sender who picked, picked.
func (self *HarnessSessionQueue) beside(session string, request HarnessSessionRequest, folder *harnessFolder) string {
	if request.WhenBusy == HarnessWhenBusyNew || request.WhenBusy == HarnessWhenBusyQueue {
		return ""
	}
	reason := ""
	for _, held := range self.reservations {
		if held.request.Id == request.Id || !held.decision.NewSession {
			continue
		}
		if held.session == session && request.Program != (Id{}) && request.Program == held.request.Program {
			return harnessQueuedContinues
		}
		if !request.ReadOnly && !held.request.ReadOnly && !folder.apart(held.folder) {
			reason = harnessQueuedSameFolder
		}
	}
	return reason
}

// Whether a waiting run has to go on waiting though its place is free: for work
// under way in another session, or for a run of its program sent before it.
func (self *HarnessSessionQueue) waits(held *harnessSessionReservation) bool {
	if held.request.WhenBusy == HarnessWhenBusyNew {
		return false
	}
	if self.beside(held.session, held.request, held.folder) != "" {
		return true
	}
	for _, id := range self.waiting[held.session] {
		if id == held.request.Id {
			break
		}
		if held.request.Program != (Id{}) && self.reservations[id].request.Program == held.request.Program {
			return true
		}
	}
	return false
}

// Honor the sender's choice within the attachment's actual permissions and remaining capacity. extras says that only the
// sessions this device started for runs hold a queued run back.
func (self *HarnessSessionQueue) decide(facts HarnessSessionFacts, request HarnessSessionRequest, separate bool, folder *harnessFolder) (decision HarnessSessionDecision, extras bool) {
	decision = HarnessSessionDecision{Id: request.Id, ReadOnly: request.ReadOnly}
	idle := !facts.Busy && self.active[facts.Session] == (Id{}) && len(self.waiting[facts.Session]) == 0
	beside := self.beside(facts.Session, request, folder)
	if idle && !request.Apart && beside == "" {
		decision.Reason = "started in the open session"
		return decision, false
	}
	queue := func(reason string, extras bool) (HarnessSessionDecision, bool) {
		decision.Queued = true
		decision.Reason = reason
		return decision, extras
	}
	if idle && !request.Apart {
		return queue(beside, false)
	}
	// Nothing is ahead of a run for an idle session, so only what it needs counts.
	if !idle {
		if request.WhenBusy == HarnessWhenBusyQueue {
			return queue("queued: the sender chose to queue", false)
		}
		if request.WhenBusy != HarnessWhenBusyNew {
			if request.FollowUp || request.Thread != (Id{}) && request.Thread == facts.Thread || request.Program != (Id{}) && request.Program == facts.Program {
				return queue(harnessQueuedContinues, false)
			}
			if !request.ReadOnly && !separate {
				return queue(harnessQueuedSameFolder, false)
			}
		}
	}
	// Auto's own reason to queue stands whatever the harness can do; only a
	// session this run would start asks for the harness to start one (K-35).
	if !facts.starts(request) {
		return queue(harnessQueuedNoStart, false)
	}
	if beside != "" {
		return queue(beside, true)
	}
	if self.extraLimit <= self.extra {
		return queue(fmt.Sprintf("queued: %d extra sessions already running", self.extra), true)
	}
	decision.NewSession = true
	decision.Reason = harnessNewSessionWhy(request, separate)
	return decision, false
}

// Reserve exactly one position. A queued request is never lost when
// a switch to another session turns out to be impossible.
func (self *HarnessSessionQueue) Offer(facts HarnessSessionFacts, request HarnessSessionRequest) (HarnessSessionDecision, error) {
	switch request.WhenBusy {
	case "", HarnessWhenBusyAuto, HarnessWhenBusyNew, HarnessWhenBusyQueue:
	default:
		return HarnessSessionDecision{}, ErrHarnessBusyChoice
	}
	folder := newHarnessFolder(request.Directory)
	separate := !request.ReadOnly && (request.WhenBusy == "" || request.WhenBusy == HarnessWhenBusyAuto) && folder.apart(newHarnessFolder(facts.Directory))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if facts.Session == "" || request.Id == (Id{}) || self.reservations[request.Id] != nil {
		return HarnessSessionDecision{}, ErrHarnessBusyRequest
	}
	decision, extras := self.decide(facts, request, separate, folder)
	if err := self.reserve(facts.Session, decision); err != nil {
		return HarnessSessionDecision{}, err
	}
	self.reservations[request.Id] = &harnessSessionReservation{request: request, session: facts.Session, decision: decision,
		folder: folder, why: harnessNewSessionWhy(request, separate), extras: extras}
	return decision, nil
}

// Count the reservation before a second caller can observe the same free slot.
func (self *HarnessSessionQueue) reserve(session string, decision HarnessSessionDecision) error {
	switch {
	case decision.Queued:
		if self.queueLimit <= len(self.waiting[session]) {
			return ErrHarnessSessionQueueFull
		}
		self.waiting[session] = append(self.waiting[session], decision.Id)
	case decision.NewSession:
		self.extra += 1
	default:
		self.active[session] = decision.Id
	}
	return nil
}

// Return the reserved slot or queue position to the same device.
func (self *HarnessSessionQueue) remove(reservation *harnessSessionReservation) {
	session, id := reservation.session, reservation.request.Id
	switch {
	case reservation.decision.NewSession:
		self.extra -= 1
	case reservation.decision.Queued:
		list := slices.DeleteFunc(self.waiting[session], func(current Id) bool { return current == id })
		if len(list) == 0 {
			delete(self.waiting, session)
		} else {
			self.waiting[session] = list
		}
	default:
		delete(self.active, session)
	}
	delete(self.reservations, id)
}

// Change a reservation before dispatch using the adapter’s current capabilities.
func (self *HarnessSessionQueue) Switch(facts HarnessSessionFacts, id Id, choice HarnessWhenBusy) (HarnessSessionDecision, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.reservations[id]
	if held == nil || held.started || held.session != facts.Session {
		return HarnessSessionDecision{}, ErrHarnessBusyRequest
	}
	if choice != HarnessWhenBusyNew && choice != HarnessWhenBusyQueue {
		return held.decision, ErrHarnessBusyChoice
	}
	request := held.request
	request.WhenBusy = choice
	decision, extras := self.decide(facts, request, false, held.folder)
	if held.decision.Queued == decision.Queued || held.decision.NewSession == decision.NewSession {
		return held.decision, nil
	}
	if err := self.reserve(held.session, decision); err != nil {
		return held.decision, err
	}
	self.remove(held)
	held.request, held.decision, held.extras, held.why = request, decision, extras, harnessNewSessionWhy(request, false)
	self.reservations[id] = held
	return decision, nil
}

// Close the withdrawal window as the admitted run starts.
func (self *HarnessSessionQueue) Take(id Id) (HarnessSessionDecision, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.reservations[id]
	if held == nil || held.started || held.decision.Queued {
		return HarnessSessionDecision{}, ErrHarnessBusyRequest
	}
	held.started = true
	return held.decision, nil
}

// Cancel an untaken reservation and release its position.
func (self *HarnessSessionQueue) Withdraw(id Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.reservations[id]
	if held == nil || held.started {
		return ErrHarnessBusyRequest
	}
	self.remove(held)
	return nil
}

// The adapter releases every admitted run, including a failed start.
func (self *HarnessSessionQueue) Finish(id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.reservations[id]; held != nil && held.started {
		self.remove(held)
	}
}

// Whether a run waits for the session or holds it. It reads memory alone.
func (self *HarnessSessionQueue) Holds(session string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.active[session] != (Id{}) || 0 < len(self.waiting[session])
}

// The run that started in the session and has not finished, zero for none. It reads memory alone.
func (self *HarnessSessionQueue) Running(session string) Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	id := self.active[session]
	if held := self.reservations[id]; held == nil || !held.started {
		return Id{}
	}
	return id
}

// Admit the oldest waiting run when the attachment reports it is idle. One the
// open session can't take as asked is Extra's. That one, and one that waits for
// another session's work, holds back none but a later run of its program.
func (self *HarnessSessionQueue) Idle(session string) (HarnessSessionDecision, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active[session] != (Id{}) {
		return HarnessSessionDecision{}, false
	}
	for _, id := range self.waiting[session] {
		held := self.reservations[id]
		if held.request.Apart || self.waits(held) {
			continue
		}
		self.remove(held)
		held.decision.Queued = false
		held.decision.Reason = "started in the open session"
		self.active[session] = held.request.Id
		self.reservations[held.request.Id] = held
		return held.decision, true
	}
	return HarnessSessionDecision{}, false
}

// Give the device's next free place to the session's oldest waiting run that
// starts a session of its own: one that only the device's other such sessions
// held back, at any time, and one the open session can't take as asked, once
// that session is idle.
func (self *HarnessSessionQueue) Extra(session string, idle bool) (HarnessSessionDecision, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.extraLimit <= self.extra {
		return HarnessSessionDecision{}, false
	}
	for _, id := range self.waiting[session] {
		held := self.reservations[id]
		if !held.extras && !(held.request.Apart && idle && self.active[session] == (Id{})) || self.waits(held) {
			continue
		}
		self.remove(held)
		held.decision.Queued, held.decision.NewSession, held.decision.Reason = false, true, held.why
		held.extras = false
		self.extra += 1
		self.reservations[held.request.Id] = held
		return held.decision, true
	}
	return HarnessSessionDecision{}, false
}
