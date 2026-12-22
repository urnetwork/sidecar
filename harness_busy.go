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

var (
	ErrHarnessBusyChoice       = errors.New("when_busy must be auto, new_session or queue")
	ErrHarnessSessionQueueFull = errors.New("the attached session's queue is full")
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

// Resolve links before comparison. An unresolved directory, a parent,
// a descendant or a case-only difference cannot prove disjoint work.
func harnessSeparateFolders(current, requested string) bool {
	if !filepath.IsAbs(current) || !filepath.IsAbs(requested) {
		return false
	}
	a, err := filepath.EvalSymlinks(current)
	if err != nil {
		return false
	}
	b, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return false
	}
	currentInfo, err := os.Stat(a)
	if err != nil || !currentInfo.IsDir() {
		return false
	}
	requestedInfo, err := os.Stat(b)
	if err != nil || !requestedInfo.IsDir() || os.SameFile(currentInfo, requestedInfo) {
		return false
	}
	a, b = strings.ToLower(a), strings.ToLower(b)
	outside := func(parent, child string) bool {
		relative, err := filepath.Rel(parent, child)
		return err == nil && strings.HasPrefix(relative, ".."+string(filepath.Separator))
	}
	return outside(a, b) && outside(b, a)
}

// Honor the sender's choice within the attachment's actual permissions and remaining capacity.
func (self *HarnessSessionQueue) decide(facts HarnessSessionFacts, request HarnessSessionRequest, separate bool) HarnessSessionDecision {
	decision := HarnessSessionDecision{Id: request.Id, ReadOnly: request.ReadOnly}
	if !facts.Busy && self.active[facts.Session] == (Id{}) && len(self.waiting[facts.Session]) == 0 {
		decision.Reason = "started in the attached session"
		return decision
	}
	queueAs := func(reason string) HarnessSessionDecision {
		decision.Queued = true
		decision.Reason = reason
		return decision
	}
	queue := func(reason string) HarnessSessionDecision { return queueAs("queued: " + reason) }
	if request.WhenBusy == HarnessWhenBusyQueue {
		return queue("the sender chose to queue")
	}
	reason := "the sender chose a new session"
	if request.WhenBusy != HarnessWhenBusyNew {
		switch {
		case request.FollowUp || request.Thread != (Id{}) && request.Thread == facts.Thread || request.Program != (Id{}) && request.Program == facts.Program:
			return queue("it continues the current work")
		case request.ReadOnly:
			reason = "it only reads"
		case separate:
			reason = "it works in another folder"
		default:
			return queue("it would write in the same folder")
		}
	}
	// Auto's own reason to queue stands whatever the harness can do; only a
	// session this run would start asks for the harness to start one (K-35).
	if !facts.CanStart || !facts.CanPrompt || request.ReadOnly && !facts.CanReadOnly {
		return queueAs(harnessQueuedNoStart)
	}
	if self.extraLimit <= self.extra {
		return queue(fmt.Sprintf("%d extra sessions already running", self.extra))
	}
	decision.NewSession = true
	decision.Reason = "started in a new session: " + reason
	return decision
}

// Reserve exactly one position. A queued request is never lost when
// a switch to another session turns out to be impossible.
func (self *HarnessSessionQueue) Offer(facts HarnessSessionFacts, request HarnessSessionRequest) (HarnessSessionDecision, error) {
	switch request.WhenBusy {
	case "", HarnessWhenBusyAuto, HarnessWhenBusyNew, HarnessWhenBusyQueue:
	default:
		return HarnessSessionDecision{}, ErrHarnessBusyChoice
	}
	separate := !request.ReadOnly && (request.WhenBusy == "" || request.WhenBusy == HarnessWhenBusyAuto) && harnessSeparateFolders(facts.Directory, request.Directory)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if facts.Session == "" || request.Id == (Id{}) || self.reservations[request.Id] != nil {
		return HarnessSessionDecision{}, ErrHarnessBusyRequest
	}
	decision := self.decide(facts, request, separate)
	if err := self.reserve(facts.Session, decision); err != nil {
		return HarnessSessionDecision{}, err
	}
	self.reservations[request.Id] = &harnessSessionReservation{request: request, session: facts.Session, decision: decision}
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
	decision := self.decide(facts, request, false)
	if held.decision.Queued == decision.Queued || held.decision.NewSession == decision.NewSession {
		return held.decision, nil
	}
	if err := self.reserve(held.session, decision); err != nil {
		return held.decision, err
	}
	self.remove(held)
	held.request, held.decision = request, decision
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

// Admit the oldest waiting run when the attachment reports it is idle.
func (self *HarnessSessionQueue) Idle(session string) (HarnessSessionDecision, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := self.waiting[session]
	if self.active[session] != (Id{}) || len(ids) == 0 {
		return HarnessSessionDecision{}, false
	}
	held := self.reservations[ids[0]]
	self.remove(held)
	held.decision.Queued = false
	held.decision.Reason = "started in the attached session"
	self.active[session] = held.request.Id
	self.reservations[held.request.Id] = held
	return held.decision, true
}
