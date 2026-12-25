//go:build !ios_extension && !sidecar_http

// What a view of the Harness reads after the fact (DESIGN-COMPUTE §7.11, DESIGN §5.8's remote mode; HARN-M11-09): each
// agent's newest events as each was emitted, bounded by HarnessSettings' DaemonView fields, so `ur harness` reattaching
// to a run that stayed open after its terminal closed reads what it missed, and a long poll waits for the next.
//
// The log exists only once a view first asks for it (Harness.viewLog), so an app's Harness keeps none. From then on
// Emit feeds it on the emitting goroutine, under the Harness's emit lock and so in each agent's seq order, with an
// append and a wake and nothing that blocks. An agent whose events began before the log did starts at the seq it had
// reached, so a view asking for older ones is told of the gap. A closed agent's events stay until
// DaemonViewClosedAgentCount newer ones closed, so a view sees a closed run's last events and then that it closed.
//
// The person's view also marks the person attached to the run it watches, for the life of its session
// (attachSession), so the run may raise a dialog to them (HarnessUiBroker.Attached).
//
// Safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"slices"
	"sync"
	"time"
)

// One agent's kept events.
type harnessViewRing struct {
	journal harnessEventJournal
	// the seqs of the kept events that a status watch is shown, oldest first, and the newest such seq that is no longer
	// kept, or that may have come before the journal
	statusSeqs []uint64
	statusGone uint64
	closed     bool
	// when the agent closed, among the closed agents, for dropping the oldest
	closedOrder uint64
}

// A person's run attachment and the pacing of its estimate samples.
type harnessViewRunAttachment struct {
	detach           func()
	nextWorkEstimate time.Time
}

// Whether a watch of status alone is shown events of the type.
func harnessStatusWatched(eventType HarnessEventType) bool {
	switch eventType {
	case HarnessEventAgentStart, HarnessEventAgentEnd, HarnessEventAgentSettled, HarnessEventAgentExited, HarnessEventAgentSpawned:
		return true
	}
	return false
}

// Follows what the journal dropped. With the log's stateLock held.
func (self *harnessViewRing) dropStatusWithLock() {
	for kept := self.journal.keptAfter(); len(self.statusSeqs) != 0 && self.statusSeqs[0] <= kept; self.statusSeqs = self.statusSeqs[1:] {
		self.statusGone = self.statusSeqs[0]
	}
}

// Every agent's kept events, and the person's attachments.
type harnessViewLog struct {
	settings *HarnessSettings

	stateLock  sync.Mutex
	agentRings map[Id]*harnessViewRing
	closedNext uint64
	// closed and replaced at each change, so a waiter selects on the channel it read with the log's state
	changed chan struct{}

	// the runs each person's session attached, by the session's done channel
	sessionRuns map[<-chan struct{}]map[Id]*harnessViewRunAttachment
	// called once a closed session's runs are detached: a test's hook, nil otherwise
	detachedHook func(session <-chan struct{})
}

// An empty log on settings.
func newHarnessViewLog(settings *HarnessSettings) *harnessViewLog {
	return &harnessViewLog{
		settings:    settings,
		agentRings:  map[Id]*harnessViewRing{},
		changed:     make(chan struct{}),
		sessionRuns: map[<-chan struct{}]map[Id]*harnessViewRunAttachment{},
	}
}

// The Harness's view log, made at its first use, from when on every event Emit stamps is kept.
func (self *Harness) viewLog() *harnessViewLog {
	if view := self.view.Load(); view != nil {
		return view
	}
	self.view.CompareAndSwap(nil, newHarnessViewLog(self.settings))
	return self.view.Load()
}

// Tells a view log, where there is one, that the agent closed.
func (self *Harness) viewClosed(agentId Id) {
	if view := self.view.Load(); view != nil {
		view.close(agentId)
	}
}

// Notifies every waiter. With stateLock held.
func (self *harnessViewLog) notifyWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// The agent's ring, made where there is none, starting past seq, the agent's seq so far. With stateLock held.
func (self *harnessViewLog) ringWithLock(agentId Id, seq uint64) *harnessViewRing {
	ring, ok := self.agentRings[agentId]
	if !ok {
		ring = &harnessViewRing{journal: harnessEventJournal{base: seq, seq: seq}, statusGone: seq}
		self.agentRings[agentId] = ring
	}
	return ring
}

// Starts keeping the agent's events past seq, its seq so far, where they are not kept already.
func (self *harnessViewLog) open(agentId Id, seq uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ringWithLock(agentId, seq)
}

// The stub kept for an event too large to keep whole: its envelope and its size.
func harnessViewStub(event *HarnessEvent, byteCount int) []byte {
	object := harnessPiObject{}
	object.set("type", event.Type)
	object.set("agent", event.Agent)
	object.set("seq", event.Seq)
	if event.Enclave != "" {
		object.set("enclave", event.Enclave)
	}
	object.set("omitted", byteCount)
	encoded, _ := object.MarshalJSON()
	return encoded
}

// Keeps a stamped event, dropping the agent's oldest past the settings' bounds, and wakes every waiter. Called in Emit:
// it never blocks.
func (self *harnessViewLog) add(agentId Id, event *HarnessEvent) {
	encoded, err := event.Json()
	if err != nil {
		encoded = harnessViewStub(event, 0)
	} else if len(encoded) > self.settings.DaemonViewEventMaxByteCount {
		encoded = harnessViewStub(event, len(encoded))
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring := self.ringWithLock(agentId, event.Seq-1)
	if ring.journal.add(event.Seq, encoded, self.settings.DaemonViewEventCount, self.settings.DaemonViewEventByteCount) {
		if harnessStatusWatched(event.Type) {
			ring.statusSeqs = append(ring.statusSeqs, event.Seq)
		}
		ring.dropStatusWithLock()
		self.notifyWithLock()
	}
}

// Marks the agent closed, dropping the oldest closed agents past DaemonViewClosedAgentCount, and wakes every waiter.
func (self *harnessViewLog) close(agentId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring, ok := self.agentRings[agentId]
	if !ok || ring.closed {
		return
	}
	ring.closed = true
	self.closedNext += 1
	ring.closedOrder = self.closedNext
	closedCount := 0
	for _, other := range self.agentRings {
		if other.closed {
			closedCount += 1
		}
	}
	for ; self.settings.DaemonViewClosedAgentCount < closedCount; closedCount -= 1 {
		oldestId, oldest := Id{}, (*harnessViewRing)(nil)
		for id, other := range self.agentRings {
			if other.closed && (oldest == nil || other.closedOrder < oldest.closedOrder) {
				oldestId, oldest = id, other
			}
		}
		delete(self.agentRings, oldestId)
	}
	self.notifyWithLock()
}

// What a read of one agent's events found.
type harnessViewRead struct {
	// the events past the seq asked, oldest first, each its JSON as emitted
	events []json.RawMessage
	// the seq of the last event read, else the seq asked
	next uint64
	// the log no longer holds, or never held, some event past the seq asked
	gap bool
	// the agent closed and nothing past next follows
	closed bool
	// the last sequence and closure bit at a gap with no events retained
	resumeAfter  uint64
	resumeClosed bool
	// the log holds the agent
	known bool
	// closed at the log's next change, read with the state above
	changed <-chan struct{}
}

// The agent's events past after, at most eventCount and byteCount of them but always one where there is one.
func (self *harnessViewLog) read(agentId Id, after uint64, eventCount int, byteCount int) *harnessViewRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	read := &harnessViewRead{next: after, changed: self.changed, events: []json.RawMessage{}}
	ring, ok := self.agentRings[agentId]
	if !ok {
		return read
	}
	read.known = true
	read.events, read.next, read.gap = ring.journal.read(after, eventCount, byteCount)
	read.closed = ring.closed && ring.journal.seq <= read.next
	if read.gap && len(read.events) == 0 {
		read.resumeAfter, read.resumeClosed = ring.journal.seq, ring.closed
	}
	return read
}

// Where a view that had the agent's events up to after reads on, seq being the last the agent gave: at after, or, where
// what followed it isn't all kept, as far back as a closed agent's log goes and at the newest of an open one, whose log
// would drop more before it was read; subscribe begins sooner where the person has yet to learn something. Lost says that
// some events are not kept, and follows that any may come. To a status watch only the events it is shown count: an agent
// that streams past the log's bounds took nothing from it.
func (self *harnessViewLog) resume(agentId Id, after uint64, seq uint64, status bool) (from uint64, lost bool, follows bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring, ok := self.agentRings[agentId]
	if !ok {
		return seq, after != seq, false
	}
	journal := &ring.journal
	if journal.seq < after {
		// the agent's events were numbered anew since
		return journal.seq, true, !ring.closed
	}
	_, next, gap := journal.read(after, 1, 0)
	if !gap {
		return after, false, !ring.closed || after < journal.seq
	}
	if status {
		ring.dropStatusWithLock()
		if ring.statusGone <= after {
			from = journal.seq
			for _, shown := range ring.statusSeqs {
				if after < shown {
					from = shown - 1
					break
				}
			}
			return from, false, !ring.closed || from < journal.seq
		}
	}
	if !ring.closed || len(journal.events) == 0 {
		return journal.seq, true, !ring.closed
	}
	return next - 1, true, true
}

// The oldest cursor that every event of the agent's since is still read from, 0 where the log doesn't hold the agent.
func (self *harnessViewLog) keptAfter(agentId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		return ring.journal.keptAfter()
	}
	return 0
}

// The seq before the agent's newest start or settling that is kept, whether it works since, and whether one is kept.
func (self *harnessViewLog) workAfter(agentId Id) (before uint64, works bool, kept bool) {
	events := func() []harnessEventJournalEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if ring, ok := self.agentRings[agentId]; ok {
			return slices.Clone(ring.journal.events)
		}
		return nil
	}()
	for _, event := range slices.Backward(events) {
		var envelope struct {
			Type HarnessEventType `json:"type"`
		}
		if json.Unmarshal(event.json, &envelope) != nil {
			continue
		}
		switch envelope.Type {
		case HarnessEventAgentStart, HarnessEventAgentSettled:
			return event.seq - 1, envelope.Type == HarnessEventAgentStart, true
		}
	}
	return 0, false, false
}

// Marks the person attached to the run for the life of session, the done channel of the view's session, once for each
// run of a session, detaching every run it attached once session closes. A nil session, a call no session reader
// watches, attaches only until the answer's detach is called.
func (self *harnessViewLog) attachSession(broker *HarnessUiBroker, session <-chan struct{}, runId Id) (detach func()) {
	if session == nil {
		return broker.AttachPerson(runId)
	}
	first, attached := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		runs, ok := self.sessionRuns[session]
		if !ok {
			runs = map[Id]*harnessViewRunAttachment{}
			self.sessionRuns[session] = runs
		}
		if _, ok := runs[runId]; ok {
			return false, true
		}
		runs[runId] = &harnessViewRunAttachment{detach: broker.AttachPerson(runId)}
		return len(runs) == 1, false
	}()
	if first && !attached {
		go func() {
			<-session
			runs, hook := func() (map[Id]*harnessViewRunAttachment, func(session <-chan struct{})) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				runs := self.sessionRuns[session]
				delete(self.sessionRuns, session)
				return runs, self.detachedHook
			}()
			for _, run := range runs {
				run.detach()
			}
			if hook != nil {
				hook(session)
			}
		}()
	}
	return func() {}
}

// Allows a time-only sample at the view's polling cadence, even when the
// attached session keeps receiving events. A standalone read has no session.
func (self *harnessViewLog) allowWorkEstimate(session <-chan struct{}, runId Id, now time.Time) bool {
	if session == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.sessionRuns[session][runId]
	if run == nil || now.Before(run.nextWorkEstimate) {
		return false
	}
	interval := max(self.settings.DaemonViewWait, self.settings.WorkUpdateMinInterval, DefaultHarnessSettings().WorkUpdateMinInterval)
	run.nextWorkEstimate = now.Add(interval)
	return true
}
