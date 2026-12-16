//go:build !ios_extension && !sidecar_http

// The event batcher (DESIGN-COMPUTE §7.6's delivery): it holds one agent's text, thinking and tool call deltas to at
// most HarnessSettings.EventRate message_update events a second, folding the deltas between them, so a phone's UI
// thread is not flooded. Work snapshots have a separate per-agent window, holding only the latest.
// Other events keep their order, even behind an already-stamped Work snapshot waiting for its window.
//
// The flushes run on the batcher's clock, never a sleep. Out is called without the state lock, one event at a time in
// each agent's order; it must not block, as a gomobile callback must not (HARN-M11-10). Safe for concurrent use.

package sidecar

import (
	"errors"
	"slices"
	"sync"
	"time"
)

// An ordinary stamped frame that follows rate-blocked Work.
type harnessWorkSuffixEvent struct {
	event     *HarnessEvent
	byteCount int64
	delta     bool
}

// A view had more non-droppable frames than it could hold in sequence.
var ErrHarnessEventBatcherOverflow = errors.New("harness: an event view fell behind and closed")

// One agent's held deltas and Work snapshots.
type harnessBatchAgent struct {
	// when its last delta went out
	lastDeltaTime time.Time
	sent          bool
	// deltas folded since, in order: a run of one kind and content block folds into one
	pending []*HarnessEvent
	// stops the flush scheduled for pending, nil for none
	stopFlush func() bool
	flushSeq  uint64
	// A received Work envelope already has a sequence. Ordinary frames behind
	// held Work cannot pass it until the snapshot goes out or is superseded.
	work       harnessWorkWindow
	workSuffix []harnessWorkSuffixEvent
}

// Folds a stream's deltas and coalesces Work, independently per agent.
type HarnessEventBatcher struct {
	settings            *HarnessSettings
	clock               Clock
	out                 func(event *HarnessEvent)
	workEventInterval   time.Duration
	workSuffixByteLimit int64

	// one delivery at a time, so each agent's events go out in order: never stateLock
	outLock sync.Mutex

	stateLock           sync.Mutex
	agents              map[string]*harnessBatchAgent
	workSuffixCount     int
	workSuffixByteCount int64
	closed              bool
}

// A batcher handing events to out, its flushes on clock (nil for real time).
func NewHarnessEventBatcher(settings *HarnessSettings, clock Clock, out func(event *HarnessEvent)) *HarnessEventBatcher {
	defaults := DefaultHarnessSettings()
	if settings == nil {
		settings = defaults
	}
	byteLimit := settings.WorkEventSuffixByteCount
	if byteLimit <= 0 {
		byteLimit = defaults.WorkEventSuffixByteCount
	}
	return &HarnessEventBatcher{
		settings:            settings,
		clock:               clockOrReal(clock),
		workEventInterval:   max(settings.WorkEventInterval, defaults.WorkEventInterval),
		workSuffixByteLimit: byteLimit,
		out:                 out,
		agents:              map[string]*harnessBatchAgent{},
	}
}

// The least time between two deltas of one agent; 0 passes every one.
func (self *HarnessEventBatcher) interval() time.Duration {
	if self.settings.EventRate <= 0 {
		return 0
	}
	return time.Second / time.Duration(self.settings.EventRate)
}

// Whether event is a delta the batcher may hold: a text, thinking or tool call delta.
func harnessEventIsDelta(event *HarnessEvent) (*HarnessAssistantMessageEvent, bool) {
	if event.Type != HarnessEventMessageUpdate {
		return nil, false
	}
	nested := event.AssistantMessageEvent()
	if nested == nil {
		return nil, false
	}
	switch nested.Type {
	case HarnessAssistantEventTextDelta, HarnessAssistantEventThinkingDelta, HarnessAssistantEventToolCallDelta:
		return nested, true
	}
	return nil, false
}

// next folded into last where both are deltas of one kind and one content block: their deltas joined, next's usage.
// nil where they do not fold.
func harnessEventFold(last *HarnessEvent, next *HarnessEvent) *HarnessEvent {
	lastNested, lastIsDelta := harnessEventIsDelta(last)
	nextNested, nextIsDelta := harnessEventIsDelta(next)
	if !lastIsDelta || !nextIsDelta || lastNested.Type != nextNested.Type ||
		lastNested.ContentIndex != nextNested.ContentIndex || last.Agent != next.Agent || last.Enclave != next.Enclave {
		return nil
	}
	usage := &HarnessPiUsage{}
	if !next.Decode("usage", usage) {
		usage = nil
	}
	folded := NewHarnessMessageUpdateEvent(usage, &HarnessAssistantMessageEvent{
		Type:         nextNested.Type,
		ContentIndex: nextNested.ContentIndex,
		Delta:        lastNested.Delta + nextNested.Delta,
		workPayload:  lastNested.workPayload || nextNested.workPayload,
	})
	folded.Agent = next.Agent
	folded.Seq = next.Seq
	folded.Enclave = next.Enclave
	return folded
}

// Takes one stamped event without changing an ordinary event's place in its agent's stream.
func (self *HarnessEventBatcher) Add(event *HarnessEvent) {
	_ = self.AddChecked(event)
}

// Takes an event, reporting terminal overflow so callers can end this feed and reopen it fresh.
func (self *HarnessEventBatcher) AddChecked(event *HarnessEvent) error {
	if event == nil {
		return nil
	}
	self.outLock.Lock()
	defer self.outLock.Unlock()
	var overflow bool
	sends := func() []*HarnessEvent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		agent, ok := self.agents[event.Agent]
		if !ok {
			agent = &harnessBatchAgent{}
			self.agents[event.Agent] = agent
		}
		if event.Type == harnessReceivedWorkUpdate {
			// New Work supersedes the old snapshot, unblocking the sequence
			// prefix before this replacement. Keep the original deadline.
			sends := self.releaseWorkSuffixWithLock(agent)
			agent.work.pending = event
			sends = append(sends, self.takeDueWorkWithLock(agent)...)
			self.armWorkWithLock(agent, event.Agent)
			return sends
		}
		sends := self.takeDueWorkWithLock(agent)
		if agent.work.pending != nil {
			if !self.holdWorkSuffixWithLock(agent, event) {
				self.discardWithLock()
				overflow = true
				return nil
			}
			return sends
		}
		return append(sends, self.addOrdinaryWithLock(agent, event)...)
	}()
	for _, send := range sends {
		self.out(send)
	}
	if overflow {
		return ErrHarnessEventBatcherOverflow
	}
	return nil
}

// The existing delta cadence. A frame other than a delta flushes earlier deltas.
func (self *HarnessEventBatcher) addOrdinaryWithLock(agent *harnessBatchAgent, event *HarnessEvent) []*HarnessEvent {
	_, isDelta := harnessEventIsDelta(event)
	if !isDelta {
		sends := self.takePendingWithLock(agent)
		return append(sends, event)
	}
	now := self.clock.Now()
	interval := self.interval()
	if len(agent.pending) == 0 && (!agent.sent || !now.Before(agent.lastDeltaTime.Add(interval))) {
		agent.lastDeltaTime = now
		agent.sent = true
		return []*HarnessEvent{event}
	}
	if n := len(agent.pending); 0 < n {
		if folded := harnessEventFold(agent.pending[n-1], event); folded != nil {
			agent.pending[n-1] = folded
		} else {
			agent.pending = append(agent.pending, event)
		}
	} else {
		agent.pending = append(agent.pending, event)
	}
	if agent.stopFlush == nil {
		agentKey := event.Agent
		agent.flushSeq++
		seq := agent.flushSeq
		// for the interval's end itself (QD-1425), and never on this goroutine, which holds the locks the flush
		// takes, should the clock have reached it already
		agent.stopFlush = ClockAfterFuncAtAsync(self.clock, agent.lastDeltaTime.Add(interval), func() {
			self.flushAgent(agentKey, seq)
		})
	}
	return nil
}

// Counts retained raw payload without a second marshal or copy.
func harnessWorkSuffixEventOf(event *HarnessEvent) harnessWorkSuffixEvent {
	byteCount := int64(64 + len(event.Type) + len(event.Agent) + len(event.Enclave))
	for _, field := range event.fields {
		byteCount += int64(32 + len(field.name) + len(field.value))
	}
	_, delta := harnessEventIsDelta(event)
	return harnessWorkSuffixEvent{event: event, byteCount: byteCount, delta: delta}
}

// Caps retention before queueing any frame. A pending delta can be
// dropped under pressure because message_end supplies the full message.
func (self *HarnessEventBatcher) holdWorkSuffixWithLock(agent *harnessBatchAgent, event *HarnessEvent) bool {
	next := harnessWorkSuffixEventOf(event)
	byteLimit := self.workSuffixByteLimit
	countLimit := max(1, self.settings.EventSubscriberBufferCount)
	fits := func() bool {
		return self.workSuffixCount < countLimit && next.byteCount <= byteLimit-self.workSuffixByteCount
	}
	if !fits() && next.delta {
		return true
	}
	for !fits() {
		if next.byteCount > byteLimit || !self.dropWorkSuffixDeltaWithLock() {
			return false
		}
	}
	self.workSuffixCount++
	self.workSuffixByteCount += next.byteCount
	agent.workSuffix = append(agent.workSuffix, next)
	return true
}

// Makes room for a lifecycle frame without dropping or reordering any
// lifecycle frame. If it cannot, the slow listener feed ends.
func (self *HarnessEventBatcher) dropWorkSuffixDeltaWithLock() bool {
	for _, agent := range self.agents {
		for i, held := range agent.workSuffix {
			if held.delta {
				self.workSuffixCount--
				self.workSuffixByteCount -= held.byteCount
				agent.workSuffix = slices.Delete(agent.workSuffix, i, i+1)
				return true
			}
		}
	}
	return false
}

// Terminates an overflowed view without keeping callbacks or pending frames.
func (self *HarnessEventBatcher) discardWithLock() {
	self.closed = true
	for _, agent := range self.agents {
		agent.work.discard()
		self.takePendingWithLock(agent)
	}
	self.agents = nil
	self.workSuffixCount, self.workSuffixByteCount = 0, 0
}

// Offers the ordinary frames no longer blocked behind a held Work sequence.
func (self *HarnessEventBatcher) releaseWorkSuffixWithLock(agent *harnessBatchAgent) []*HarnessEvent {
	suffix := agent.workSuffix
	agent.workSuffix = nil
	var sends []*HarnessEvent
	for _, held := range suffix {
		self.workSuffixCount--
		self.workSuffixByteCount -= held.byteCount
		sends = append(sends, self.addOrdinaryWithLock(agent, held.event)...)
	}
	return sends
}

// Sends only eligible Work, opening the ordered suffix behind it.
func (self *HarnessEventBatcher) takeDueWorkWithLock(agent *harnessBatchAgent) []*HarnessEvent {
	if agent.work.pending == nil {
		return nil
	}
	event := agent.work.takeDue(self.clock.Now(), self.workEventInterval)
	if event == nil {
		return nil
	}
	sends := self.addOrdinaryWithLock(agent, event)
	return append(sends, self.releaseWorkSuffixWithLock(agent)...)
}

// Schedules the existing Work deadline for this agent only.
func (self *HarnessEventBatcher) armWorkWithLock(agent *harnessBatchAgent, agentKey string) {
	agent.work.arm(self.clock, self.workEventInterval, func(seq uint64) {
		self.flushWork(agentKey, seq)
	})
}

// Sends a Work snapshot followed by its unblocked frames when its deadline arrives.
func (self *HarnessEventBatcher) flushWork(agentKey string, seq uint64) {
	self.outLock.Lock()
	defer self.outLock.Unlock()
	sends := func() []*HarnessEvent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agent, ok := self.agents[agentKey]
		if !ok || self.closed || !agent.work.timerFired(seq) {
			return nil
		}
		sends := self.takeDueWorkWithLock(agent)
		self.armWorkWithLock(agent, agentKey)
		return sends
	}()
	for _, send := range sends {
		self.out(send)
	}
}

// What agent holds, now out of it, its scheduled flush stopped. Called with stateLock held.
func (self *HarnessEventBatcher) takePendingWithLock(agent *harnessBatchAgent) []*HarnessEvent {
	if agent.stopFlush != nil {
		agent.stopFlush()
		agent.stopFlush = nil
	}
	pending := agent.pending
	agent.pending = nil
	if 0 < len(pending) {
		agent.lastDeltaTime = self.clock.Now()
		agent.sent = true
	}
	return pending
}

// Sends what one agent holds: its interval ended.
func (self *HarnessEventBatcher) flushAgent(agentKey string, seq uint64) {
	self.outLock.Lock()
	defer self.outLock.Unlock()
	sends := func() []*HarnessEvent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		agent, ok := self.agents[agentKey]
		if !ok || self.closed || agent.stopFlush == nil || seq != agent.flushSeq {
			return nil
		}
		agent.stopFlush = nil
		return self.takePendingWithLock(agent)
	}()
	for _, send := range sends {
		self.out(send)
	}
}

// Drains ordinary deltas and due Work. Flush does not bypass the Work limit.
func (self *HarnessEventBatcher) Flush() {
	self.flush(false)
}

// Ends delivery without waiting for a future Work window. Drains ordinary
// frames and due Work, then discards only an ineligible live snapshot.
func (self *HarnessEventBatcher) Close() {
	self.flush(true)
}

// Drains in order, dropping any rate-blocked snapshot only at terminal close.
func (self *HarnessEventBatcher) flush(closing bool) {
	self.outLock.Lock()
	defer self.outLock.Unlock()
	sends := func() []*HarnessEvent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		self.closed = closing
		var sends []*HarnessEvent
		for _, agent := range self.agents {
			sends = append(sends, self.takeDueWorkWithLock(agent)...)
			if closing {
				agent.work.discard()
				sends = append(sends, self.releaseWorkSuffixWithLock(agent)...)
			}
			sends = append(sends, self.takePendingWithLock(agent)...)
		}
		return sends
	}()
	for _, send := range sends {
		self.out(send)
	}
}

// The live Work type is decoded only. It is not registered with the native
// stamper until this build has an authorized Work producer.
const harnessReceivedWorkUpdate HarnessEventType = "work_update"

// One agent's incoming Work cadence. Its owner holds the delivery lock.
type harnessWorkWindow struct {
	pending  *HarnessEvent
	lastTime time.Time
	sent     bool
	stop     func() bool
	timerSeq uint64
}

// Removes a pending snapshot only when it is eligible for delivery.
func (self *harnessWorkWindow) takeDue(now time.Time, interval time.Duration) *HarnessEvent {
	if self.pending == nil || (self.sent && now.Before(self.lastTime.Add(interval))) {
		return nil
	}
	event := self.pending
	self.pending = nil
	self.stopTimer()
	self.sent, self.lastTime = true, now
	return event
}

// Keeps the original eligibility time while newer snapshots replace pending.
func (self *harnessWorkWindow) arm(clock Clock, interval time.Duration, flush func(uint64)) {
	if self.pending == nil || self.stop != nil {
		return
	}
	self.timerSeq++
	seq := self.timerSeq
	self.stop = ClockAfterFuncAtAsync(clock, self.lastTime.Add(interval), func() {
		flush(seq)
	})
}

// Admits only the current timer, including when a stopped callback raced it.
func (self *harnessWorkWindow) timerFired(seq uint64) bool {
	if self.stop == nil || seq != self.timerSeq {
		return false
	}
	self.stop = nil
	return true
}

// Invalidates a timer even if it already started waiting on the owner's lock.
func (self *harnessWorkWindow) stopTimer() {
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
	self.timerSeq++
}

// Terminal destruction drops only the not-yet-deliverable wire snapshot.
func (self *harnessWorkWindow) discard() {
	self.stopTimer()
	self.pending = nil
}
