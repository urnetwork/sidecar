//go:build !ios_extension && !sidecar_http

// How a run's live text waits for a view (DESIGN-COMPUTE §7.6's delivery): consecutive deltas of one agent, one kind and
// one content block are joined, never dropped, and joining a delta costs the delta's own size, whatever the text before
// it. The batcher's tick, a subscriber's queue and the view log's ring all hold text this way.
//
//	run    harnessDeltaRun: the joined text of consecutive deltas, at most EventDeltaRunByteCount of it, so appending
//	       never copies more than one run's text. A run that keeps marks can give the text past any sequence it holds,
//	       which is how a view that stopped in the middle of a run goes on with no letter lost or shown twice
//	queue  HarnessEventQueue: the events of every agent, in each agent's order, bounded in events and bytes. A delta joins
//	       its agent's last event where that is a run it continues, so a listener that stands still finds the whole text
//	       waiting as a few events. Offer answers false when the bound is reached by what cannot be joined, and the
//	       owner says what follows: a listener then reads the session from the record from where it stopped
//
// A run is its owner's, under the owner's lock. The queue is safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/json"
	"sort"
	"sync"
)

// The bytes deltas join up to: EventDeltaRunByteCount, or its default where it is not set.
func (self *HarnessSettings) eventDeltaRunByteCount() int {
	if self != nil && 0 < self.EventDeltaRunByteCount {
		return self.EventDeltaRunByteCount
	}
	return DefaultHarnessSettings().EventDeltaRunByteCount
}

// Where one joined delta ends in its run's text.
type harnessDeltaMark struct {
	seq uint64
	end int
}

// The joined text of consecutive deltas of one agent, kind and content block.
type harnessDeltaRun struct {
	agent        string
	enclave      string
	kind         string
	contentIndex int
	// a joined text holds a private argument where any of its deltas did
	workPayload bool
	// the newest delta's usage, which is the message's so far
	usage json.RawMessage
	// the first and last sequences joined
	first uint64
	last  uint64
	text  []byte
	// where each delta ends, kept only where a reader may stop between two
	marks []harnessDeltaMark
	// the event of a run of one delta, handed on as it came
	single *HarnessEvent
}

// A run of event's delta alone, false where event is no text, thinking or tool call delta. marked keeps where each joined
// delta ends.
func newHarnessDeltaRun(event *HarnessEvent, marked bool) (*harnessDeltaRun, bool) {
	nested, isDelta := harnessEventIsDelta(event)
	if !isDelta {
		return nil, false
	}
	run := &harnessDeltaRun{
		agent: event.Agent, enclave: event.Enclave, kind: nested.Type, contentIndex: nested.ContentIndex, workPayload: nested.workPayload,
		usage: event.Field("usage"), first: event.Seq, last: event.Seq, text: []byte(nested.Delta), single: event,
	}
	if marked {
		run.marks = []harnessDeltaMark{{seq: event.Seq, end: len(run.text)}}
	}
	return run, true
}

// Whether next goes on where the run ends and fits byteLimit with it. A non-positive limit is none.
func (self *harnessDeltaRun) joins(next *harnessDeltaRun, byteLimit int) bool {
	return self.agent == next.agent && self.enclave == next.enclave && self.kind == next.kind && self.contentIndex == next.contentIndex &&
		self.last <= next.first && (byteLimit <= 0 || len(self.text)+len(next.text) <= byteLimit)
}

// Appends next's text, at the cost of that text.
func (self *harnessDeltaRun) join(next *harnessDeltaRun) {
	if self.marks != nil {
		for _, mark := range next.marks {
			self.marks = append(self.marks, harnessDeltaMark{seq: mark.seq, end: len(self.text) + mark.end})
		}
	}
	self.text = append(self.text, next.text...)
	self.workPayload = self.workPayload || next.workPayload
	self.usage = next.usage
	self.last = next.last
	self.single = nil
}

// A run of its own holding the text past the sequence after, all of it where the run starts past it. Only a run with marks
// can be cut.
func (self *harnessDeltaRun) since(after uint64) *harnessDeltaRun {
	since := *self
	since.marks = nil
	text := self.text
	if self.first <= after {
		since.single = nil
		if index := sort.Search(len(self.marks), func(i int) bool { return after < self.marks[i].seq }); 0 < index {
			text = text[self.marks[index-1].end:]
			since.first = after + 1
		}
	}
	since.text = nil
	if since.single == nil {
		since.text = bytes.Clone(text)
	}
	return &since
}

// The run as one event, stamped with its last delta's sequence: the delta as it came where it joined no other.
func (self *harnessDeltaRun) event() *HarnessEvent {
	if self.single != nil {
		return self.single
	}
	nested := &HarnessAssistantMessageEvent{Type: self.kind, ContentIndex: self.contentIndex, Delta: string(self.text), workPayload: self.workPayload}
	encoded, _ := nested.object().MarshalJSON()
	usage := self.usage
	if usage == nil {
		usage, _ = json.Marshal(&HarnessPiUsage{})
	}
	event := newHarnessEventOf(HarnessEventMessageUpdate, "usage", usage, "assistantMessageEvent", json.RawMessage(encoded))
	event.setDelta(encoded, nested)
	event.Agent, event.Enclave, event.Seq = self.agent, self.enclave, self.last
	return event
}

// The bytes the run holds, its marks among them.
func (self *harnessDeltaRun) byteCount() int64 {
	return int64(harnessQueuedEventByteCount + len(self.text) + len(self.usage) + 16*len(self.marks))
}

// What an event costs beside its members, for the bounds: its envelope and the queue's own entry.
const harnessQueuedEventByteCount = 256

// The bytes an event's members hold, without a marshal or a copy.
func harnessEventByteCount(event *HarnessEvent) int64 {
	byteCount := int64(harnessQueuedEventByteCount + len(event.Type) + len(event.Agent) + len(event.Enclave))
	for _, field := range event.fields {
		byteCount += int64(32 + len(field.name) + len(field.value))
	}
	return byteCount
}

// One waiting entry: an event, or a run of deltas.
type harnessQueuedEvent struct {
	event     *HarnessEvent
	run       *harnessDeltaRun
	byteCount int64
}

// Events waiting for one listener: see the file header's queue row.
type HarnessEventQueue struct {
	eventLimit   int
	byteLimit    int64
	runByteLimit int

	stateLock sync.Mutex
	// oldest first
	events    []*harnessQueuedEvent
	byteCount int64
	// each agent's newest waiting entry, which alone a delta may join
	agentLasts map[string]*harnessQueuedEvent
	wake       chan struct{}
}

// An empty queue with settings' bounds: EventSubscriberBufferCount events, at least one, and EventSubscriberByteCount.
func NewHarnessEventQueue(settings *HarnessSettings) *HarnessEventQueue {
	byteLimit := settings.EventSubscriberByteCount
	if byteLimit <= 0 {
		byteLimit = DefaultHarnessSettings().EventSubscriberByteCount
	}
	return &HarnessEventQueue{
		eventLimit: max(1, settings.EventSubscriberBufferCount), byteLimit: byteLimit, runByteLimit: settings.eventDeltaRunByteCount(),
		agentLasts: map[string]*harnessQueuedEvent{}, wake: make(chan struct{}, 1),
	}
}

// Takes event without waiting, joining a delta to the text its agent's last waiting event holds. False where the queue is
// full: nothing was taken. One event is always taken where none waits. The queue shares event and never changes it.
func (self *HarnessEventQueue) Offer(event *HarnessEvent) bool {
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run, isDelta := newHarnessDeltaRun(event, false)
		last := self.agentLasts[event.Agent]
		if isDelta && last != nil && last.run != nil && last.run.joins(run, self.runByteLimit) {
			added := int64(len(run.text))
			if self.byteLimit < self.byteCount+added {
				return false
			}
			last.run.join(run)
			last.byteCount += added
			self.byteCount += added
			return true
		}
		queued := &harnessQueuedEvent{event: event, run: run}
		if isDelta {
			queued.byteCount = run.byteCount()
		} else {
			queued.byteCount = harnessEventByteCount(event)
		}
		if 0 < len(self.events) && (self.eventLimit <= len(self.events) || self.byteLimit < self.byteCount+queued.byteCount) {
			return false
		}
		self.events = append(self.events, queued)
		self.byteCount += queued.byteCount
		self.agentLasts[event.Agent] = queued
		return true
	}()
	if taken {
		select {
		case self.wake <- struct{}{}:
		default:
		}
	}
	return taken
}

// The oldest waiting event, now out of the queue, nil where none waits.
func (self *HarnessEventQueue) Take() *HarnessEvent {
	queued := func() *harnessQueuedEvent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.events) == 0 {
			return nil
		}
		queued := self.events[0]
		self.events[0] = nil
		self.events = self.events[1:]
		if len(self.events) == 0 {
			// the backing array of a burst goes with it
			self.events = nil
		}
		self.byteCount -= queued.byteCount
		agent := harnessQueuedAgent(queued)
		if self.agentLasts[agent] == queued {
			delete(self.agentLasts, agent)
		}
		return queued
	}()
	switch {
	case queued == nil:
		return nil
	case queued.run != nil:
		// out of the queue, nothing joins the run any more
		return queued.run.event()
	}
	return queued.event
}

// The agent a waiting entry is of.
func harnessQueuedAgent(queued *harnessQueuedEvent) string {
	if queued.run != nil {
		return queued.run.agent
	}
	return queued.event.Agent
}

// Drops what waits and answers the sequence before the oldest dropped event of each agent: where a listener that fell
// behind stopped, and so where its read of the record goes on.
func (self *HarnessEventQueue) Clear() map[string]uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	agentAfters := map[string]uint64{}
	for _, queued := range self.events {
		agent, seq := harnessQueuedAgent(queued), uint64(0)
		if queued.run != nil {
			seq = queued.run.first
		} else {
			seq = queued.event.Seq
		}
		if _, ok := agentAfters[agent]; !ok {
			agentAfters[agent] = seq - min(seq, 1)
		}
	}
	self.events, self.byteCount = nil, 0
	self.agentLasts = map[string]*harnessQueuedEvent{}
	return agentAfters
}

// Ready once an event waits, after an Offer that took one. A listener drains the queue at each.
func (self *HarnessEventQueue) Wake() <-chan struct{} {
	return self.wake
}

// The events waiting, and the bytes they hold.
func (self *HarnessEventQueue) Waiting() (int, int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.events), self.byteCount
}
