//go:build !ios_extension && !sidecar_http

// The event batcher (DESIGN-COMPUTE §7.6's delivery): it holds one agent's text, thinking and tool call deltas to at
// most HarnessSettings.EventRate message_update events a second, folding the deltas between them, so a phone's UI
// thread is not flooded. Work snapshots have a separate per-agent window, holding only the latest.
// Other events keep their order, even behind an already-stamped Work snapshot waiting for its window.
//
// Text is never dropped. A tick's deltas are joined as harness_event_queue.go joins them, each at its own cost, and are
// encoded once as they leave. Deltas behind held Work join the frame before them, so they take room but no place, and
// text past the bound sends the held Work early rather than lose a letter.
//
// The flushes run on the batcher's clock, never a sleep. Out is called without the state lock, one event at a time in
// each agent's order; it must not block, as a gomobile callback must not (HARN-M11-10). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"time"
)

// An ordinary stamped frame that follows rate-blocked Work, or a run of deltas.
type harnessWorkSuffixEvent struct {
	event     *HarnessEvent
	run       *harnessDeltaRun
	byteCount int64
}

// A view had more non-droppable frames than it could hold in sequence.
var ErrHarnessEventBatcherOverflow = errors.New("harness: an event view fell behind and closed")

// One agent's held deltas and Work snapshots.
type harnessBatchAgent struct {
	// when its last delta went out
	lastDeltaTime time.Time
	sent          bool
	// deltas joined since, in order: a run of one kind and content block is one
	pending          []*harnessDeltaRun
	pendingByteCount int64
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

// Whether event is a delta the batcher may hold: a text, thinking or tool call delta. The nested event is only to be read.
func harnessEventIsDelta(event *HarnessEvent) (*HarnessAssistantMessageEvent, bool) {
	if event.Type != HarnessEventMessageUpdate {
		return nil, false
	}
	if delta := event.delta; delta != nil && bytes.Equal(delta.encoded, event.fields.get("assistantMessageEvent")) {
		return delta.nested, true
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
	run, lastIsDelta := newHarnessDeltaRun(last, false)
	nextRun, nextIsDelta := newHarnessDeltaRun(next, false)
	if !lastIsDelta || !nextIsDelta || !run.joins(nextRun, 0) {
		return nil
	}
	run.join(nextRun)
	return run.event()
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
			switch self.holdWorkSuffixWithLock(agent, event) {
			case harnessWorkSuffixHeld:
				return sends
			case harnessWorkSuffixFull:
				self.discardWithLock()
				overflow = true
				return nil
			}
			// more text than may wait: the snapshot goes now, ahead of its window, and the text after it
			sends = append(sends, self.releaseWorkWithLock(agent)...)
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
	run, isDelta := newHarnessDeltaRun(event, false)
	if !isDelta {
		sends := self.takePendingWithLock(agent)
		return append(sends, event)
	}
	return self.addDeltaWithLock(agent, run)
}

// Sends a delta where the agent's interval has passed, else joins it to what waits for the interval's end.
func (self *HarnessEventBatcher) addDeltaWithLock(agent *harnessBatchAgent, run *harnessDeltaRun) []*HarnessEvent {
	now := self.clock.Now()
	interval := self.interval()
	if len(agent.pending) == 0 && (!agent.sent || !now.Before(agent.lastDeltaTime.Add(interval))) {
		agent.lastDeltaTime = now
		agent.sent = true
		return []*HarnessEvent{run.event()}
	}
	if n := len(agent.pending); 0 < n && agent.pending[n-1].joins(run, self.settings.eventDeltaRunByteCount()) {
		agent.pending[n-1].join(run)
		agent.pendingByteCount += int64(len(run.text))
	} else {
		agent.pending = append(agent.pending, run)
		agent.pendingByteCount += run.byteCount()
	}
	if self.workSuffixByteLimit <= agent.pendingByteCount {
		// more text in one interval than may wait: it goes now
		return self.takePendingWithLock(agent)
	}
	if agent.stopFlush == nil {
		agentKey := run.agent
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

// What became of a frame behind held Work.
type harnessWorkSuffixHold int

const (
	// it waits behind the snapshot
	harnessWorkSuffixHeld harnessWorkSuffixHold = iota
	// text past the bound, which may not be dropped: the snapshot must go first
	harnessWorkSuffixRelease
	// frames past the bound that cannot be joined: the feed ends
	harnessWorkSuffixFull
)

// Holds a frame behind the agent's Work within the bounds on every agent's together. A delta joins the frame before it
// where that is a run it continues.
func (self *HarnessEventBatcher) holdWorkSuffixWithLock(agent *harnessBatchAgent, event *HarnessEvent) harnessWorkSuffixHold {
	run, isDelta := newHarnessDeltaRun(event, false)
	roomByteCount := self.workSuffixByteLimit - self.workSuffixByteCount
	if n := len(agent.workSuffix); isDelta && 0 < n {
		last := &agent.workSuffix[n-1]
		if last.run != nil && last.run.joins(run, self.settings.eventDeltaRunByteCount()) {
			added := int64(len(run.text))
			if roomByteCount < added {
				return harnessWorkSuffixRelease
			}
			last.run.join(run)
			last.byteCount += added
			self.workSuffixByteCount += added
			return harnessWorkSuffixHeld
		}
	}
	next := harnessWorkSuffixEvent{event: event, run: run, byteCount: harnessEventByteCount(event)}
	if max(1, self.settings.EventSubscriberBufferCount) <= self.workSuffixCount || roomByteCount < next.byteCount {
		if isDelta || slices.ContainsFunc(agent.workSuffix, func(held harnessWorkSuffixEvent) bool { return held.run != nil }) {
			return harnessWorkSuffixRelease
		}
		return harnessWorkSuffixFull
	}
	self.workSuffixCount++
	self.workSuffixByteCount += next.byteCount
	agent.workSuffix = append(agent.workSuffix, next)
	return harnessWorkSuffixHeld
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
		if held.run != nil {
			sends = append(sends, self.addDeltaWithLock(agent, held.run)...)
			continue
		}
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

// Sends the held Work before its window ends, and the frames behind it.
func (self *HarnessEventBatcher) releaseWorkWithLock(agent *harnessBatchAgent) []*HarnessEvent {
	event := agent.work.pending
	if event == nil {
		return nil
	}
	agent.work.discard()
	agent.work.sent, agent.work.lastTime = true, self.clock.Now()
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
	agent.pending, agent.pendingByteCount = nil, 0
	if 0 < len(pending) {
		agent.lastDeltaTime = self.clock.Now()
		agent.sent = true
	}
	events := make([]*HarnessEvent, 0, len(pending))
	for _, run := range pending {
		events = append(events, run.event())
	}
	return events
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
