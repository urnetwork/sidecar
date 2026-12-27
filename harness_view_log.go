//go:build !ios_extension && !sidecar_http

// What a view of the Harness reads after the fact (DESIGN-COMPUTE §7.11, DESIGN §5.8's remote mode; HARN-M11-09): each
// agent's newest events as each was emitted, bounded by HarnessSettings' DaemonView fields, so `ur harness` reattaching
// to a run that stayed open after its terminal closed reads what it missed, and a long poll waits for the next.
//
// Emit feeds it on the emitting goroutine, under the agent's emit lock and so in its seq order, with an append and a wake
// and nothing that blocks. Keeping a delta costs the delta alone: it joins the text before it and is encoded only when a
// view reads it (harness_event_journal.go). A view of one agent is woken by that agent's events alone; a view of every
// agent waits on changed.
//
// It keeps two amounts. Until a view of the daemon first asks for it (Harness.viewLog), an agent no thread watches has its
// current turn alone, within ViewEventByteCount, so a thread that opens while an answer is written shows what is written
// already, and two hundred agents at work hold two hundred turns, not their histories. From then on it keeps every agent
// within DaemonViewEventCount and DaemonViewEventByteCount. An agent whose events began before those did starts at the seq
// it had reached, so a view asking for older ones is told of the gap. A closed agent's events stay until
// DaemonViewClosedAgentCount newer ones closed, so a view sees a closed run's last events and then that it closed.
//
// All agents' events together keep within DaemonViewTotalByteCount (§53.7). Past it the oldest of any agent is dropped, a
// joined text by its newest delta, and a view that had not read it is told of the gap.
//
// A thread starts where the log and the run's record agree (openThread): at the last turn_start or agent_settled, every
// node up to the agent's leaf then is in the record, and all that came after is in the log. What an earlier event said
// and still holds, an approval that waits, a dialog, a job at work, the run's cost, stands in the log by its id until
// another event ends it, however long ago it was.
//
// The person's view also marks the person attached to the run it watches, for the life of its session
// (attachSession), so the run may raise a dialog to them (HarnessUiBroker.Attached).
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"container/heap"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

// An event that still holds, by the id it is told of again.
type harnessViewStanding struct {
	seq  uint64
	json json.RawMessage
	// something waits on the person, so it stays until it ends, whatever the bound
	waits bool
}

// One agent's kept events.
type harnessViewRing struct {
	journal harnessEventJournal
	// the journal's bytes as the log last counted them, its oldest entry's order, 0 for none, and the ring's place among
	// those that keep one
	byteCount   int64
	oldestOrder uint64
	oldestIndex int
	// the last place where the log and the record agree, a turn's start or its settling: the seq before the turn, or of
	// the settling, and the agent's leaf node then, empty where none was seen
	startAfter  uint64
	startLeafId string
	started     bool
	// the agent is in a turn
	running bool
	// what earlier events said that still holds
	standing map[string]*harnessViewStanding
	// the threads that watch the agent
	threadCount int
	// the seqs of the kept events that a status watch is shown, oldest first, and the newest such seq that is no longer
	// kept, or that may have come before the journal
	statusSeqs []uint64
	statusGone uint64

	closed bool
	// when the agent closed, among the closed agents, for dropping the oldest
	closedOrder uint64
	// closed at the agent's next event or its close, made at the first wait since the last, so an event no view waits for
	// makes none
	changed chan struct{}
}

// The channel closed at the agent's next change. With the log's stateLock held.
func (self *harnessViewRing) changedWithLock() <-chan struct{} {
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return self.changed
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
	for kept := self.journal.oldestAfter(); len(self.statusSeqs) != 0 && self.statusSeqs[0] <= kept; self.statusSeqs = self.statusSeqs[1:] {
		self.statusGone = self.statusSeqs[0]
	}
}

// Every agent's kept events, and the person's attachments.
type harnessViewLog struct {
	settings *HarnessSettings

	stateLock sync.Mutex
	// a view of the daemon asked, so every agent's events are kept
	keepsAll   bool
	agentRings map[Id]*harnessViewRing
	closedNext uint64
	// the bytes the rings keep, as last counted, and the rings that keep any, the one with the oldest entry first
	byteCount   int64
	oldestRings harnessViewOldestRings
	// the events ever added, which order them among the agents
	orderCount uint64
	// closed at the next change of any agent, for a view that follows them all, made at the first wait since the last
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
		sessionRuns: map[<-chan struct{}]map[Id]*harnessViewRunAttachment{},
	}
}

// The Harness's view log for a view that may ask for any agent's events: from the first use on, every event is kept.
func (self *Harness) viewLog() *harnessViewLog {
	view := self.threadLog()
	view.keepAll()
	return view
}

// The Harness's view log for a thread, which watches one agent.
func (self *Harness) threadLog() *harnessViewLog {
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

// Wakes the views waiting on ring's agent, and those that follow every agent. With stateLock held.
func (self *harnessViewLog) notifyWithLock(ring *harnessViewRing) {
	if ring.changed != nil {
		close(ring.changed)
		ring.changed = nil
	}
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
}

// The channel closed at the next change of any agent. With stateLock held.
func (self *harnessViewLog) changedWithLock() <-chan struct{} {
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return self.changed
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

// Forgets the agent's events. With stateLock held.
func (self *harnessViewLog) dropRingWithLock(agentId Id) {
	ring := self.agentRings[agentId]
	delete(self.agentRings, agentId)
	ring.journal = harnessEventJournal{base: ring.journal.seq, seq: ring.journal.seq}
	self.countWithLock(ring)
}

// Counts what ring's journal keeps now, after a change of it. With stateLock held.
func (self *harnessViewLog) countWithLock(ring *harnessViewRing) {
	self.byteCount += ring.journal.byteCount - ring.byteCount
	ring.byteCount = ring.journal.byteCount
	order := uint64(0)
	if entries := ring.journal.events; len(entries) != 0 {
		order = entries[0].order
	}
	if order == ring.oldestOrder {
		return
	}
	held := ring.oldestOrder != 0
	ring.oldestOrder = order
	switch {
	case order == 0:
		heap.Remove(&self.oldestRings, ring.oldestIndex)
	case held:
		heap.Fix(&self.oldestRings, ring.oldestIndex)
	default:
		heap.Push(&self.oldestRings, ring)
	}
}

// The rings that keep an entry, a heap by the oldest entry of each.
type harnessViewOldestRings []*harnessViewRing

// See sort.Interface.
func (self harnessViewOldestRings) Len() int {
	return len(self)
}

// See sort.Interface.
func (self harnessViewOldestRings) Less(i int, j int) bool {
	return self[i].oldestOrder < self[j].oldestOrder
}

// See sort.Interface.
func (self harnessViewOldestRings) Swap(i int, j int) {
	self[i], self[j] = self[j], self[i]
	self[i].oldestIndex, self[j].oldestIndex = i, j
}

// See heap.Interface.
func (self *harnessViewOldestRings) Push(ring any) {
	ring.(*harnessViewRing).oldestIndex = len(*self)
	*self = append(*self, ring.(*harnessViewRing))
}

// See heap.Interface.
func (self *harnessViewOldestRings) Pop() any {
	last := len(*self) - 1
	ring := (*self)[last]
	(*self)[last] = nil
	*self = (*self)[:last]
	return ring
}

// The number of the agent's last event, 0 for one the log does not hold.
func (self *harnessViewLog) seqOf(agentId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		return ring.journal.seq
	}
	return 0
}

// The seq before the oldest event of the agent kept, 0 for one the log does not hold.
func (self *harnessViewLog) oldestAfter(agentId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		return ring.journal.oldestAfter()
	}
	return 0
}

// What the agent's events up to after said that still holds, in the order they said it, never nil.
func (self *harnessViewLog) standingTo(agentId Id, after uint64) []json.RawMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		return ring.standingTo(after)
	}
	return []json.RawMessage{}
}

// Whether something the agent said waits on the person.
func (self *harnessViewLog) waits(agentId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		for _, standing := range ring.standing {
			if standing.waits {
				return true
			}
		}
	}
	return false
}

// Wakes the views that wait on the agent, with nothing new.
func (self *harnessViewLog) wake(agentId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ring, ok := self.agentRings[agentId]; ok {
		self.notifyWithLock(ring)
	}
}

// Has the agent's events begin past seq, with nothing before them, and wakes the views that wait on it.
func (self *harnessViewLog) beginAt(agentId Id, seq uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring := self.ringWithLock(agentId, seq)
	ring.journal = harnessEventJournal{base: seq, seq: seq}
	ring.standing, ring.started = nil, false
	ring.statusSeqs, ring.statusGone = nil, seq
	self.countWithLock(ring)
	self.notifyWithLock(ring)
}

// Starts keeping the agent's events past seq, its seq so far, where they are not kept already.
func (self *harnessViewLog) open(agentId Id, seq uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ringWithLock(agentId, seq)
}

// Where a watch of an agent begins, and the events it had until then.
type harnessWatchStart struct {
	// the seq it begins after
	after uint64
	// the events past after that were kept as it began, for a watch from the oldest; empty for any other
	backlog []harnessEventJournalRead
	// the seq to read on from
	next uint64
}

// Begins a watch of the agent past after, seq being the agent's now, and keeps its events from then on. From 0 it begins at
// the oldest event kept, which is taken in the same step with all that follow it, so that none is dropped before the
// watch reads them. ok is false where the agent has not reached another after, or an event past it is gone.
func (self *harnessViewLog) beginWatch(agentId Id, seq uint64, after uint64) (start *harnessWatchStart, ok bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	journal := &self.ringWithLock(agentId, seq).journal
	if after == 0 {
		start = &harnessWatchStart{after: journal.oldestAfter()}
		start.backlog, start.next, _ = journal.collect(start.after, math.MaxInt, math.MaxInt)
		return start, true
	}
	if seq < after || after < journal.oldestAfter() {
		return nil, false
	}
	return &harnessWatchStart{after: after, next: after}, true
}

// Begins a watch of the agent from now on, seq being the agent's now, and keeps its events from then on. Where one of
// requests, those that wait on the person, was said before now, the watch begins with the oldest of them that is kept: one
// who comes later can answer it too.
func (self *harnessViewLog) beginNow(agentId Id, seq uint64, requests []*HarnessUiRequest) (after uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring := self.ringWithLock(agentId, seq)
	after = seq
	for _, request := range requests {
		standing, ok := ring.standing[harnessViewRequestPrefix+request.Id]
		if ok && ring.journal.oldestAfter() < standing.seq {
			after = min(after, standing.seq-1)
		}
	}
	return after
}

// Whether the agent closed and seq was its last event, so that a watch that has it is owed nothing more.
func (self *harnessViewLog) endedAt(agentId Id, seq uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring, ok := self.agentRings[agentId]
	return ok && ring.closed && ring.journal.seq == seq
}

// Keeps every agent's events from now on.
func (self *harnessViewLog) keepAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keepsAll = true
}

// The bounds of what is kept of an agent, and of one event. With stateLock held.
func (self *harnessViewLog) boundsWithLock() (eventCount int, byteCount int64, eventByteCount int) {
	settings := self.settings
	if self.keepsAll {
		return settings.DaemonViewEventCount, settings.DaemonViewEventByteCount, settings.DaemonViewEventMaxByteCount
	}
	byteCount = settings.viewEventByteCount()
	return settings.DaemonViewEventCount, byteCount, min(settings.DaemonViewEventMaxByteCount, int(byteCount/2))
}

// The most bytes of a member a stub keeps, so that a stub still says which call ended and how, and what a run left open.
const harnessViewStubMemberByteCount = 16 * 1024

// The stub kept for an event too large to keep whole: its envelope, its small members and its size.
func harnessViewStub(event *HarnessEvent, byteCount int) []byte {
	object := harnessPiObject{}
	object.set("type", event.Type)
	object.set("agent", event.Agent)
	object.set("seq", event.Seq)
	if event.Enclave != "" {
		object.set("enclave", event.Enclave)
	}
	object.set("omitted", byteCount)
	for _, member := range event.fields {
		if len(member.value) <= harnessViewStubMemberByteCount && object.get(member.name) == nil {
			object.setRaw(member.name, member.value)
		}
	}
	encoded, _ := object.MarshalJSON()
	return encoded
}

// What the id begins with that a dialog's request holds by.
const harnessViewRequestPrefix = "request "

// What event says that holds until another ends it: the id it holds by, empty for none, whether it ends what held, and
// whether it waits on the person.
func harnessViewStandingOf(event *HarnessEvent) (id string, ends bool, waits bool) {
	named := func(prefix string, member string) string {
		value := ""
		if !event.Decode(member, &value) || value == "" {
			return ""
		}
		return prefix + value
	}
	switch event.Type {
	case HarnessEventApprovalPending:
		return named("approval ", "approvalId"), false, true
	case HarnessEventApprovalResolved:
		return named("approval ", "approvalId"), true, false
	case HarnessEventCallParked, HarnessEventCallResumed:
		call := event.ParkedCall()
		if call == nil {
			return "", false, false
		}
		// one whose effect changed goes back to the person, and waits still
		return "parked " + call.Id.String(), event.Type == HarnessEventCallResumed && call.Outcome != HarnessParkedChanged, false
	case HarnessEventUiRequest:
		return named(harnessViewRequestPrefix, "id"), false, true
	case HarnessEventUiResponse:
		return named(harnessViewRequestPrefix, "id"), true, false
	case HarnessEventJobStart, HarnessEventJobUpdate:
		return named("job ", "job"), false, false
	case HarnessEventJobEnd:
		return named("job ", "job"), true, false
	case HarnessEventWait:
		wait := event.Wait()
		if wait == nil {
			return "", false, false
		}
		return fmt.Sprintf("wait %d", wait.Id), wait.Phase == HarnessWaitPhaseEnd, false
	case HarnessEventAttestation:
		return named("model ", "model"), false, false
	case HarnessEventUsage, HarnessEventQueueUpdate, HarnessEventWorkUpdate:
		return string(event.Type), false, false
	}
	return "", false, false
}

// Keeps or ends what event says that holds. With stateLock held.
func (self *harnessViewLog) standWithLock(ring *harnessViewRing, event *HarnessEvent, encoded []byte) {
	id, ends, waits := harnessViewStandingOf(event)
	if id == "" {
		return
	}
	if ends {
		delete(ring.standing, id)
		return
	}
	if ring.standing == nil {
		ring.standing = map[string]*harnessViewStanding{}
	}
	ring.standing[id] = &harnessViewStanding{seq: event.Seq, json: encoded, waits: waits}
	for self.settings.viewStandingCount() < len(ring.standing) {
		oldestId := ""
		for id, standing := range ring.standing {
			if !standing.waits && (oldestId == "" || standing.seq < ring.standing[oldestId].seq) {
				oldestId = id
			}
		}
		if oldestId == "" {
			return
		}
		delete(ring.standing, oldestId)
	}
}

// Notes a turn's start or its settling as where a thread opens, and drops the turn before it for an agent nothing
// watches. With stateLock held.
func (self *harnessViewLog) startWithLock(ring *harnessViewRing, event *HarnessEvent) {
	switch event.Type {
	case HarnessEventTurnStart:
		ring.startAfter, ring.running = event.Seq-1, true
	case HarnessEventAgentSettled:
		ring.startAfter, ring.running = event.Seq, false
	default:
		return
	}
	ring.startLeafId, ring.started = event.leafNodeId, true
	if !self.keepsAll && ring.threadCount == 0 {
		ring.journal.dropTo(ring.startAfter)
	}
}

// Keeps a stamped event, dropping the agent's oldest past the settings' bounds, and wakes the views of the agent. Called in
// Emit: it never blocks, and a delta is joined to the text before it without encoding either.
func (self *harnessViewLog) add(agentId Id, event *HarnessEvent) {
	settings := self.settings
	eventCount, byteCount, eventByteCount := func() (int, int64, int) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.boundsWithLock()
	}()
	run, isDelta := newHarnessDeltaRun(event, true)
	isDelta = isDelta && len(run.text) <= eventByteCount
	var encoded []byte
	if !isDelta {
		var err error
		if encoded, err = event.Json(); err != nil {
			encoded = harnessViewStub(event, 0)
		} else if len(encoded) > eventByteCount {
			encoded = harnessViewStub(event, len(encoded))
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring := self.ringWithLock(agentId, event.Seq-1)
	added := false
	if isDelta {
		added = ring.journal.addDelta(run, settings.eventDeltaRunByteCount(), eventCount, byteCount)
	} else if added = ring.journal.add(event.Seq, encoded, eventCount, byteCount); added {
		if harnessStatusWatched(event.Type) {
			ring.statusSeqs = append(ring.statusSeqs, event.Seq)
		}
		self.startWithLock(ring, event)
		self.standWithLock(ring, event, encoded)
	}
	if added {
		self.orderCount += 1
		if entries := ring.journal.events; len(entries) != 0 {
			entries[len(entries)-1].order = self.orderCount
		}
		self.countWithLock(ring)
		for settings.DaemonViewTotalByteCount < self.byteCount && 0 < len(self.oldestRings) {
			oldest := self.oldestRings[0]
			oldest.journal.dropOldest()
			self.countWithLock(oldest)
		}
		ring.dropStatusWithLock()
		self.notifyWithLock(ring)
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
	ring.closed, ring.running = true, false
	if !self.keepsAll && ring.threadCount == 0 {
		self.notifyWithLock(ring)
		self.dropRingWithLock(agentId)
		return
	}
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
		// a view waiting on it reads that the log no longer holds it
		self.notifyWithLock(oldest)
		self.dropRingWithLock(oldestId)
	}
	self.notifyWithLock(ring)
}

// Where a thread of an agent starts.
type harnessViewStart struct {
	after    uint64
	leafId   string
	started  bool
	running  bool
	standing []json.RawMessage
	// the newest plan any event told, in the turn too, nil for none
	work json.RawMessage
}

// Whether a view may read the agent's events: one of the daemon, or a thread that watches it.
func (self *harnessViewLog) watches(agentId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring, ok := self.agentRings[agentId]
	return self.keepsAll || ok && 0 < ring.threadCount
}

// Opens a thread of the agent, whose events are kept from its start on until closeThread.
func (self *harnessViewLog) openThread(agentId Id, seq uint64) *harnessViewStart {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring := self.ringWithLock(agentId, seq)
	ring.threadCount += 1
	return ring.start()
}

// Where a thread of the agent starts, for a view that keeps its events another way.
func (self *harnessViewLog) threadStart(agentId Id, seq uint64) *harnessViewStart {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ringWithLock(agentId, seq).start()
}

// Ends a thread. The agent's events are its current turn's again at its next.
func (self *harnessViewLog) closeThread(agentId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ring, ok := self.agentRings[agentId]
	if !ok || ring.threadCount == 0 {
		return
	}
	ring.threadCount -= 1
	if ring.closed && ring.threadCount == 0 && !self.keepsAll {
		self.dropRingWithLock(agentId)
	}
}

// The start of a thread, with what stands from before it in the order it was said. With the log's stateLock held.
func (self *harnessViewRing) start() *harnessViewStart {
	start := &harnessViewStart{after: self.startAfter, leafId: self.startLeafId, started: self.started, running: self.running}
	if !self.started {
		// the log began in the middle of what the agent does
		start.after = self.journal.seq
	}
	start.standing = self.standingTo(start.after)
	if work := self.standing[string(HarnessEventWorkUpdate)]; work != nil {
		start.work = work.json
	}
	return start
}

// What the events up to after said that still holds, in the order they said it, never nil. With the log's stateLock held.
func (self *harnessViewRing) standingTo(after uint64) []json.RawMessage {
	standing := []*harnessViewStanding{}
	for _, event := range self.standing {
		if event.seq <= after {
			standing = append(standing, event)
		}
	}
	slices.SortFunc(standing, func(a *harnessViewStanding, b *harnessViewStanding) int { return cmp.Compare(a.seq, b.seq) })
	encoded := make([]json.RawMessage, len(standing))
	for i, event := range standing {
		encoded[i] = event.json
	}
	return encoded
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
	// closed at the agent's next change, read with the state above
	changed <-chan struct{}
}

// The agent's events past after, at most eventCount and byteCount of them but always one where there is one. A view waits
// on changed, which only the agent's own events close.
func (self *harnessViewLog) read(agentId Id, after uint64, eventCount int, byteCount int) *harnessViewRead {
	read := &harnessViewRead{next: after, events: []json.RawMessage{}}
	reads := func() []harnessEventJournalRead {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		ring, ok := self.agentRings[agentId]
		if !ok {
			read.changed = self.changedWithLock()
			return nil
		}
		read.known = true
		read.changed = ring.changedWithLock()
		reads, next, gap := ring.journal.collect(after, eventCount, byteCount)
		read.next, read.gap = next, gap
		read.closed = ring.closed && ring.journal.seq <= read.next
		if read.gap && len(reads) == 0 {
			read.resumeAfter, read.resumeClosed = ring.journal.seq, ring.closed
		}
		return reads
	}()
	read.events = harnessEventJournalEncode(reads)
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
