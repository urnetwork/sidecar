//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// The events of an agent of another device, as a link brings them.
type testLinkAgent struct {
	t   *testing.T
	id  Id
	seq uint64
	log *HarnessLinkLog
}

func newTestLinkAgent(t *testing.T, running bool, settings *HarnessSettings) *testLinkAgent {
	id := NewId()
	return &testLinkAgent{t: t, id: id, log: NewHarnessLinkLog(id, running, settings)}
}

func (self *testLinkAgent) add(kind HarnessEventType, fields ...string) uint64 {
	self.t.Helper()
	self.seq += 1
	event := NewHarnessEvent(kind)
	event.Agent, event.Seq = self.id.String(), self.seq
	for i := 0; i < len(fields); i += 2 {
		if err := event.SetField(fields[i], fields[i+1]); err != nil {
			self.t.Fatal(err)
		}
	}
	self.log.Add(event)
	return self.seq
}

func (self *testLinkAgent) read(after uint64) *HarnessViewEvents {
	self.t.Helper()
	events, err := self.log.ViewEvents(self.t.Context(), after, 0)
	if err != nil {
		self.t.Fatal(err)
	}
	return events
}

func testLinkSeqs(events *HarnessViewEvents) []uint64 {
	seqs := []uint64{}
	for _, raw := range events.Events {
		event := &HarnessEvent{}
		if json.Unmarshal(raw, event) == nil {
			seqs = append(seqs, event.Seq)
		}
	}
	return seqs
}

// A thread of a link that has every event starts at the first, and one that lost the beginning starts at the first turn
// that comes after an entry the events named, up to which the record holds the run.
func TestHarnessLinkLogStart(t *testing.T) {
	agent := newTestLinkAgent(t, false, nil)
	if start := agent.log.Start(); !start.IsBroken || start.IsWhole || start.After != 0 {
		t.Fatalf("before the link begins: %+v", start)
	}
	agent.log.Begin(0)
	agent.add(HarnessEventAgentStart)
	agent.add(HarnessEventTurnStart)
	agent.add(HarnessEventMessageEnd, "entry", "a")
	if start := agent.log.Start(); !start.IsWhole || start.IsBroken || start.After != 0 || start.LeafEntryId != "" || !start.Running {
		t.Fatalf("every event: %+v", start)
	}

	agent = newTestLinkAgent(t, true, nil)
	agent.seq = 40
	agent.log.Begin(40)
	agent.add(HarnessEventMessageUpdate)
	start := agent.log.Start()
	if !start.IsBroken || start.After != 40 || !start.Running {
		t.Fatalf("in the middle of a message: %+v", start)
	}
	if events := agent.read(40); events.Gap || !slices.Equal(testLinkSeqs(events), []uint64{41}) {
		t.Fatalf("its events: %+v", events)
	}
	agent.add(HarnessEventMessageEnd, "entry", "a")
	if events := agent.read(41); events.Gap {
		t.Fatalf("an entry alone: %+v", events)
	}
	// a waiting thread is told at once
	told := make(chan *HarnessViewEvents, 1)
	go func() {
		events, _ := agent.log.ViewEvents(t.Context(), 42, 20*time.Second)
		told <- events
	}()
	after := agent.add(HarnessEventTurnStart) - 1
	if events := <-told; events == nil || !events.Gap && !slices.Equal(testLinkSeqs(events), []uint64{43}) {
		t.Fatalf("a turn after an entry: %+v", events)
	}
	if events := agent.read(43); !events.Gap || len(events.Events) != 0 {
		t.Fatalf("a turn after an entry: %+v", events)
	}
	agent.add(HarnessEventMessageEnd, "entry", "b")
	agent.add(HarnessEventAgentSettled)
	for range 2 {
		if start = agent.log.Start(); start.IsBroken || start.IsWhole || start.After != after || start.LeafEntryId != "a" || start.Running {
			t.Fatalf("a turn after an entry: %+v", start)
		}
	}
	if events := agent.read(start.After); events.Gap || !slices.Equal(testLinkSeqs(events), []uint64{43, 44, 45}) {
		t.Fatalf("the events after the start: %+v", events)
	}
	if !agent.log.Names("b") || !agent.log.Names("a") || agent.log.Names("c") {
		t.Fatal("the entries that the events named")
	}
	agent.log.Restart()
	if events := agent.read(45); !events.Gap || events.Next != 45 {
		t.Fatalf("a start asked for: %+v", events)
	}
}

// The log keeps its newest events within its bounds, and starts a thread where they and the record still meet.
func TestHarnessLinkLogIsBounded(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.ViewEventByteCount = 64 * 1024
	agent := newTestLinkAgent(t, false, settings)
	agent.log.Begin(0)
	text := strings.Repeat("x", 1024)
	for i := range 400 {
		agent.add(HarnessEventTurnStart)
		agent.add(HarnessEventMessageEnd, "entry", string(rune('A'+i%26))+text[:4], "text", text)
	}
	start := agent.log.Start()
	if start.IsWhole || start.IsBroken || start.After == 0 || start.LeafEntryId == "" {
		t.Fatalf("start %+v", start)
	}
	if held := agent.log.view.byteCount; settings.ViewEventByteCount < held {
		t.Fatalf("%d bytes held", held)
	}
	if 200 < len(agent.log.meetings) || 200 < len(agent.log.entries) {
		t.Fatalf("%d places and %d entries held", len(agent.log.meetings), len(agent.log.entries))
	}
	next := start.After
	for next < agent.seq {
		events := agent.read(next)
		if events.Gap || events.Next <= next {
			t.Fatalf("after %d: %+v", next, events)
		}
		next = events.Next
	}
	if !agent.read(start.After - 4).Gap {
		t.Fatal("no gap before the oldest event")
	}
}

// Events that the other device keeps to itself leave holes in the numbers, which are no gap. A link that begins again goes
// on where the last left off, or starts the thread again from elsewhere, which every start after it says: the first may be
// that of a thread that was hidden before it could take it.
func TestHarnessLinkLogAcrossLinks(t *testing.T) {
	agent := newTestLinkAgent(t, false, nil)
	agent.log.Begin(6)
	agent.seq = 9
	agent.add(HarnessEventAgentStart)
	agent.seq = 14
	agent.add(HarnessEventTurnStart)
	if events := agent.read(6); events.Gap || !slices.Equal(testLinkSeqs(events), []uint64{10, 15}) {
		t.Fatalf("numbers that were kept back: %+v", events)
	}
	before := agent.log.Start().RestartCount
	agent.log.Begin(15)
	agent.add(HarnessEventMessageEnd, "entry", "a")
	if events := agent.read(15); events.Gap || !slices.Equal(testLinkSeqs(events), []uint64{16}) || agent.log.Seq() != 16 {
		t.Fatalf("a link that goes on: %+v", events)
	}
	if count := agent.log.Start().RestartCount; count != before {
		t.Fatalf("a link that goes on: %d restarts after %d", count, before)
	}
	// one that cannot go on begins at what the other device keeps
	agent.log.Begin(11)
	if events := agent.read(16); !events.Gap {
		t.Fatalf("a link that begins again: %+v", events)
	}
	agent.seq = 14
	agent.add(HarnessEventTurnStart)
	agent.seq = 15
	agent.add(HarnessEventMessageEnd, "entry", "a")
	for range 2 {
		if start := agent.log.Start(); !start.IsBroken || start.After != 11 || start.RestartCount == before {
			t.Fatalf("start %+v, after %d restarts", start, before)
		}
	}
	if events := agent.read(11); events.Gap || !slices.Equal(testLinkSeqs(events), []uint64{15, 16}) {
		t.Fatalf("its events: %+v", events)
	}

	// how many in a row began past the last event the log had
	for _, link := range []struct {
		after  uint64
		missed int
	}{
		{after: 16, missed: 0}, {after: 30, missed: 1}, {after: 25, missed: 1}, {after: 60, missed: 2}, {after: 60, missed: 0}, {after: 90, missed: 1},
	} {
		if agent.log.Begin(link.after); agent.log.MissedCount() != link.missed {
			t.Fatalf("a link after %d: %d missed, want %d", link.after, agent.log.MissedCount(), link.missed)
		}
	}

	// an older device doesn't say where its events begin
	agent = newTestLinkAgent(t, false, nil)
	agent.log.Start()
	agent.seq = 56
	agent.add(HarnessEventMessageUpdate)
	if events := agent.read(0); !events.Gap {
		t.Fatalf("a start not told: %+v", events)
	}
	if start := agent.log.Start(); !start.IsBroken || start.After != 56 {
		t.Fatalf("start %+v", start)
	}
}
