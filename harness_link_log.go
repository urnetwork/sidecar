//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The events of one agent that runs on another device, kept for the thread that shows it here (DESIGN-COMPUTE §7.6, §7.10).
// A link brings them (harness_remote_event_stream.go), and the thread follows them by its cursor as it follows an agent of
// this device (harness_view_watch.go).
//
// The thread takes what is older from the run's record, in the member's vault. An agent here says where the record and the
// events meet, its leaf entry as a turn starts. A link doesn't say it, but the events do: an entry is named as its message
// ends, so the entry named last before a turn is the one the record holds up to there. The thread begins at the first such
// turn that the log holds whole, or, where every event since the agent's first came, with those alone. Else it begins in
// the middle of something: nothing says yet what the record holds before it, and the text being written has lost its
// beginning. That thread is told to open again as soon as a turn starts after an entry.
//
// The other device may keep more for a link that begins (harnessViewLog.beginWatch) than this log, which holds what a
// thread of this device does: ViewEventByteCount.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"
)

// A place where the events and the record meet: the record holds what is up to leafId, the events past after the rest.
type harnessLinkMeeting struct {
	after  uint64
	leafId string
}

// An entry of the record that an event named as it ended.
type harnessLinkEntry struct {
	seq uint64
	id  string
}

// Where a thread of a link's log starts, as HarnessViewStart says it for an agent of this device.
type HarnessLinkStart struct {
	// The seq to ask ViewEvents from.
	After uint64
	// The last entry of the run before After, empty where IsWhole or IsBroken.
	LeafEntryId string
	// Every event since the agent's first is past After, so the record has nothing before them that they do not say, but for
	// the run that this one goes on from.
	IsWhole bool
	// Events before After are lost and nothing says up to where the record holds them. The first text is without its
	// beginning. The thread is told of a gap once it can start better.
	IsBroken bool
	// How often the log had its thread start again, by now. A thread goes on after the last event that it has only where
	// this is as it was when it started: else that event may be of a link before, whose dialogs can't be answered any more.
	RestartCount int
	Running      bool
	Standing     []json.RawMessage
}

// The plan of the agent, by the events of its links.
type HarnessLinkWork struct {
	// Its newest change, whose Work is nil for a plan that was cleared. Nil unless IsKnown. Not to be changed.
	Update *HarnessWorkUpdate
	// An event told the plan. Until one does, nothing says whether there is one: a device of an earlier version tells a plan
	// only as it changes.
	IsKnown bool
	// The number of the event that told it.
	Seq uint64
	// The agent works now.
	Running bool
	// What the run did up to its last settled turn that an event told, nil for none.
	Counts *AgentWorkCounts
}

// See the file header.
type HarnessLinkLog struct {
	agentId Id
	clock   Clock
	view    *harnessViewLog

	stateLock sync.Mutex
	// a first event came or the start was told, so the log has a place in the agent's events
	begun   bool
	running bool
	// oldest first, of what the log still holds
	meetings []harnessLinkMeeting
	entries  []harnessLinkEntry
	// the entry named last, empty for none
	leafId string
	// what the events say of the plan, and of what the run did
	work   HarnessLinkWork
	counts *AgentWorkCounts
	// the thread that started last did so in the middle of something
	isBroken bool
	// how often the thread was to start again, and how often that was as it last started
	restartCount, startedCount int
	// how many links in a row began past the event that the log had last
	missedCount int
}

// The log of agentId, which was running or not as the link was opened. settings nil for the defaults.
func NewHarnessLinkLog(agentId Id, running bool, settings *HarnessSettings) *HarnessLinkLog {
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	view := newHarnessViewLog(settings)
	// its events are kept across turns, as those of an agent that a thread watches
	view.openThread(agentId, 0)
	return &HarnessLinkLog{agentId: agentId, clock: RealClock{}, view: view, running: running}
}

// The link's events come after start (HarnessRemoteReply.Starts). Without it they do so from the first that comes. A log
// that has events goes on with them where start is the last, and begins again elsewhere, for which its thread starts again.
func (self *HarnessLinkLog) Begin(start uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if seq := self.view.seqOf(self.agentId); self.begun && seq == start {
		self.missedCount = 0
		return
	} else if self.begun && seq < start {
		self.missedCount += 1
	}
	self.view.beginAt(self.agentId, start)
	if self.begun {
		self.meetings, self.entries, self.leafId, self.work, self.counts = nil, nil, "", HarnessLinkWork{}, nil
		self.restartWithLock()
	}
	self.begun = true
}

// How many links in a row could not go on from the log's last event. Where the agent says more than its link carries, each
// ends once the other device has let go of what comes next, and one that begins at the oldest event kept only falls behind
// again. The caller begins at the newest then, and the record has the rest.
func (self *HarnessLinkLog) MissedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.missedCount
}

// Keeps an event of the agent. One that it has already, or that has no number, is ignored.
func (self *HarnessLinkLog) Add(event *HarnessEvent) {
	if event == nil || event.Seq == 0 || event.Agent != self.agentId.String() {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.begun {
		self.begun = true
		self.view.beginAt(self.agentId, event.Seq-1)
	}
	if event.Seq <= self.view.seqOf(self.agentId) {
		return
	}
	meetingCount := len(self.meetings)
	switch event.Type {
	case HarnessEventTurnStart:
		self.running = true
		self.meetWithLock(event.Seq - 1)
	case HarnessEventAgentStart:
		self.running = true
	case HarnessEventAgentSettled:
		self.running = false
		self.meetWithLock(event.Seq)
	case HarnessEventWorkUpdate:
		// one that doesn't read leaves the plan unknown rather than the one before it
		update := event.WorkUpdate()
		self.work = HarnessLinkWork{Update: update, IsKnown: update != nil, Seq: event.Seq}
	case HarnessEventUsage:
		if meter := event.TurnMeter(); meter != nil && meter.Counts != nil {
			self.counts = meter.Counts
		}
	}
	entryId := ""
	if event.Decode("entry", &entryId) && entryId != "" {
		self.leafId = entryId
		self.entries = append(self.entries, harnessLinkEntry{seq: event.Seq, id: entryId})
	}
	self.view.add(self.agentId, event)
	oldest := self.view.oldestAfter(self.agentId)
	for 0 < len(self.meetings) && self.meetings[0].after < oldest {
		self.meetings = self.meetings[1:]
	}
	for 0 < len(self.entries) && self.entries[0].seq <= oldest {
		self.entries = self.entries[1:]
	}
	if self.isBroken && meetingCount < len(self.meetings) {
		self.restartWithLock()
	}
}

// Notes that the events past after go on from the entry named last, where one was named. With stateLock held.
func (self *HarnessLinkLog) meetWithLock(after uint64) {
	if self.leafId != "" {
		self.meetings = append(self.meetings, harnessLinkMeeting{after: after, leafId: self.leafId})
	}
}

// Has the thread start again, and wakes who waits for it. With stateLock held.
func (self *HarnessLinkLog) restartWithLock() {
	self.isBroken = false
	self.restartCount += 1
	self.view.wake(self.agentId)
}

// Has the thread start again, for one that can start better now by what the record holds.
func (self *HarnessLinkLog) Restart() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.restartWithLock()
}

// Masks every event kept, each as shown has it and none of one that shown can't check, and has the thread start again: the
// person redacted a value (harness_remote_shown.go), which no text shown before may hold any longer. The event that says so has
// the number of the last one, so Add passes over it.
func (self *HarnessLinkLog) Redact(shown func(event *HarnessEvent) *HarnessEvent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.view.mask(self.agentId, shown)
	if update := self.work.Update; update != nil {
		event := NewHarnessWorkUpdateEvent(update)
		event.Agent, event.Seq = self.agentId.String(), self.work.Seq
		if masked := shown(event); masked != nil {
			self.work.Update = masked.WorkUpdate()
		} else {
			self.work.Update = nil
		}
		self.work.IsKnown = self.work.Update != nil
	}
	self.restartWithLock()
}

// Where a thread starts now.
func (self *HarnessLinkLog) Start() *HarnessLinkStart {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.startedCount, self.isBroken = self.restartCount, false
	start := &HarnessLinkStart{After: self.view.oldestAfter(self.agentId), RestartCount: self.restartCount, Running: self.running}
	switch {
	case self.begun && start.After == 0:
		start.IsWhole = true
	case 0 < len(self.meetings):
		start.After, start.LeafEntryId = self.meetings[0].after, self.meetings[0].leafId
	default:
		start.IsBroken = true
		self.isBroken = true
	}
	start.Standing = self.view.standingTo(self.agentId, start.After)
	return start
}

// The number of the last event kept.
func (self *HarnessLinkLog) Seq() uint64 {
	return self.view.seqOf(self.agentId)
}

// The plan as the events have it now.
func (self *HarnessLinkLog) Work() *HarnessLinkWork {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	work := self.work
	work.Running, work.Counts = self.running, self.counts.copy()
	return &work
}

// Whether a dialog waits on the person. Its answer goes by the link that brought it, so a link after that one has to bring
// it again.
func (self *HarnessLinkLog) Waits() bool {
	return self.view.waits(self.agentId)
}

// Whether an event that the log holds named the entry.
func (self *HarnessLinkLog) Names(entryId string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.entries, func(entry harnessLinkEntry) bool { return entry.id == entryId })
}

// The events past after, at once where there are some, else after the first or after wait. Gap says that the thread starts
// again (Start): events past after are gone, the link began anew, or there is a better place now.
func (self *HarnessLinkLog) ViewEvents(ctx context.Context, after uint64, wait time.Duration) (*HarnessViewEvents, error) {
	restarts := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.startedCount != self.restartCount
	}
	if restarts() {
		return &HarnessViewEvents{Events: []json.RawMessage{}, Next: after, Gap: true}, nil
	}
	read, err := self.view.await(ctx, self.clock, self.agentId, after, wait, restarts)
	if err != nil {
		return nil, err
	}
	events := harnessViewEventsOf(read)
	if restarts() {
		events.Events, events.Next, events.Gap = []json.RawMessage{}, after, true
	}
	return events, nil
}
