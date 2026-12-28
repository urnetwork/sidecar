//go:build !ios_extension && !sidecar_http

// A run's live text reaches every view whole and in order, however slowly a view takes it (DESIGN-COMPUTE §7.6's delivery):
// a subscriber that stands still, a view that stops in the middle of an answer, a tick of thousands of deltas; and a view
// of one agent is not woken by another's text. The costs are counted, not timed: a delta allocates as much after a long
// session as after a short one. All data is synthetic.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// A Harness that only emits, on settings or the defaults.
func newHarnessEmitTestHarness(t testing.TB, settings *HarnessSettings) *Harness {
	t.Helper()
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	harness := &Harness{settings: settings, stamper: newHarnessEventStamper(), subscribers: newHarnessSubscribers(settings, nil), agents: map[Id]*harnessAgent{}}
	t.Cleanup(harness.subscribers.close)
	return harness
}

// A text delta of content block index.
func harnessTestDelta(index int, text string) *HarnessEvent {
	return NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: HarnessAssistantEventTextDelta, ContentIndex: index, Delta: text})
}

func mustEmit(t testing.TB, harness *Harness, agentId Id, event *HarnessEvent) {
	t.Helper()
	if err := harness.Emit(agentId, event); err != nil {
		t.Fatal(err)
	}
}

// An agent that closes right after its run, as one whose session is on another device by now, still tells a listener that is
// behind all that it hadn't heard: the text, how the run ended and where the session went.
func TestHarnessCloseStillTellsHowTheRunEnded(t *testing.T) {
	harness := newHarnessEmitTestHarness(t, nil)
	agentId := NewId()
	entered, gate, got := make(chan struct{}), make(chan struct{}), make(chan HarnessEventType, 8)
	harness.Subscribe(func(event *HarnessEvent) {
		if event.Type == HarnessEventAgentStart {
			close(entered)
			<-gate
		}
		got <- event.Type
	})
	mustEmit(t, harness, agentId, NewHarnessAgentStartEvent())
	<-entered
	mustEmit(t, harness, agentId, harnessTestDelta(0, "The run's last words."))
	mustEmit(t, harness, agentId, NewHarnessAgentEndEvent(nil, false))
	mustEmit(t, harness, agentId, NewHarnessAgentSettledEvent(false, HarnessStopSessionHeld))
	mustEmit(t, harness, agentId, NewHarnessSessionLeftEvent(NewId(), false))
	harness.subscribers.close()
	close(gate)
	for _, want := range []HarnessEventType{HarnessEventAgentStart, HarnessEventMessageUpdate, HarnessEventAgentEnd, HarnessEventAgentSettled,
		HarnessEventSessionLeft} {
		if eventType := <-got; eventType != want {
			t.Fatalf("got %s where %s was to come", eventType, want)
		}
	}
}

// A subscriber that stands still while an answer of many times its queue streams gets every letter in order, then the
// frames that follow it. Before, the text past the queue's count was dropped.
func TestHarnessSlowSubscriberLosesNoText(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.EventSubscriberBufferCount = 8
	harness := newHarnessEmitTestHarness(t, settings)
	entered, gate, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	got := &strings.Builder{}
	seqs := []uint64{}
	unsubscribe := harness.Subscribe(func(event *HarnessEvent) {
		if event.Type == HarnessEventAgentStart {
			close(entered)
			<-gate
		}
		if nested := event.AssistantMessageEvent(); nested != nil {
			got.WriteString(nested.Delta)
		}
		seqs = append(seqs, event.Seq)
		if event.Type == HarnessEventAgentSettled {
			close(done)
		}
	})
	defer unsubscribe()
	agentId := NewId()
	mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventAgentStart))
	<-entered
	sent := &strings.Builder{}
	for i := range 5000 {
		text := fmt.Sprintf("word %d ", i)
		sent.WriteString(text)
		mustEmit(t, harness, agentId, harnessTestDelta(0, text))
	}
	mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventAgentSettled))
	close(gate)
	<-done
	if got.String() != sent.String() {
		t.Fatalf("the slow subscriber got %d bytes of %d", got.Len(), sent.Len())
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] <= seqs[i-1] {
			t.Fatalf("event %d came after event %d", seqs[i], seqs[i-1])
		}
	}
}

// Text of another content block, a thinking block and a frame between two runs of text each keep their place.
func TestHarnessEventQueueKeepsMessageBoundaries(t *testing.T) {
	queue := NewHarnessEventQueue(DefaultHarnessSettings())
	agent, other := NewId().String(), NewId().String()
	seq := uint64(0)
	offer := func(agent string, event *HarnessEvent) {
		t.Helper()
		seq += 1
		event.Agent, event.Seq = agent, seq
		if !queue.Offer(event) {
			t.Fatalf("event %d was refused", seq)
		}
	}
	thinking := NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: HarnessAssistantEventThinkingDelta, Delta: "hm"})
	offer(agent, harnessTestDelta(0, "a"))
	offer(other, harnessTestDelta(0, "x"))
	offer(agent, harnessTestDelta(0, "b"))
	offer(agent, thinking)
	offer(agent, harnessTestDelta(1, "c"))
	offer(other, harnessTestDelta(0, "y"))
	offer(agent, NewHarnessEvent(HarnessEventAgentSettled))
	offer(agent, harnessTestDelta(1, "d"))
	got := []string{}
	for event := queue.Take(); event != nil; event = queue.Take() {
		who := "agent"
		if event.Agent == other {
			who = "other"
		}
		if nested := event.AssistantMessageEvent(); nested != nil {
			got = append(got, fmt.Sprintf("%s %s %d %q %d", who, nested.Type, nested.ContentIndex, nested.Delta, event.Seq))
		} else {
			got = append(got, fmt.Sprintf("%s %s %d", who, event.Type, event.Seq))
		}
	}
	want := []string{
		`agent text_delta 0 "ab" 3`, `other text_delta 0 "xy" 6`, `agent thinking_delta 0 "hm" 4`, `agent text_delta 1 "c" 5`,
		`agent agent_settled 7`, `agent text_delta 1 "d" 8`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("delivered\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if count, byteCount := queue.Waiting(); count != 0 || byteCount != 0 {
		t.Errorf("an empty queue counts %d events of %d bytes", count, byteCount)
	}
}

// A subscriber whose queue fills with what cannot be joined is told once and hears no more, and Clear names where each
// agent's events stopped.
func TestHarnessSubscriberToldWhenItFellBehind(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.EventSubscriberBufferCount = 2
	harness := newHarnessEmitTestHarness(t, settings)
	entered, gate, behind := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unsubscribe := harness.SubscribeUntilBehind(func(event *HarnessEvent) {
		if event.Seq == 1 {
			close(entered)
		}
		<-gate
	}, func() { close(behind) })
	defer unsubscribe()
	defer close(gate)
	agentId := NewId()
	mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventAgentStart))
	<-entered
	for range 3 {
		mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventTurnStart))
	}
	<-behind
	if harness.subscribers.hasListeners() {
		t.Error("a subscriber that fell behind is still subscribed")
	}

	queue := NewHarnessEventQueue(settings)
	for seq := uint64(5); seq <= 6; seq++ {
		if !queue.Offer(&HarnessEvent{Type: HarnessEventTurnStart, Agent: agentId.String(), Seq: seq}) {
			t.Fatal("a queue with room refused an event")
		}
	}
	if queue.Offer(&HarnessEvent{Type: HarnessEventTurnStart, Agent: agentId.String(), Seq: 7}) {
		t.Fatal("a full queue took an event")
	}
	if afters := queue.Clear(); len(afters) != 1 || afters[agentId.String()] != 4 {
		t.Errorf("a full queue stopped at %v", afters)
	}
}

// A view that stops anywhere in an answer, in the middle of joined text too, reads on with no letter lost or shown twice,
// whatever the page's bounds.
func TestHarnessViewLogReadsOnFromAnyPlace(t *testing.T) {
	// seeded: the splits are the test's, and a failure repeats
	random := rand.New(rand.NewPCG(7, 11))
	settings := DefaultHarnessSettings()
	settings.EventDeltaRunByteCount = 256
	harness := newHarnessEmitTestHarness(t, settings)
	view := harness.viewLog()
	agentId := NewId()
	sent, got := &strings.Builder{}, &strings.Builder{}
	after := uint64(0)
	read := func(eventCount int, byteCount int) {
		t.Helper()
		read := view.read(agentId, after, eventCount, byteCount)
		if read.gap {
			t.Fatalf("a gap after %d", after)
		}
		for _, encoded := range read.events {
			event := &HarnessEvent{}
			if err := json.Unmarshal(encoded, event); err != nil {
				t.Fatal(err)
			}
			if event.Seq <= after {
				t.Fatalf("event %d read again after %d", event.Seq, after)
			}
			after = event.Seq
			if nested := event.AssistantMessageEvent(); nested != nil {
				got.WriteString(nested.Delta)
			}
		}
		after = read.next
	}
	for i := range 2000 {
		if random.IntN(50) == 0 {
			mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventTurnStart))
		} else {
			text := fmt.Sprintf("%d\u00e9 ", i)
			sent.WriteString(text)
			mustEmit(t, harness, agentId, harnessTestDelta(0, text))
		}
		if random.IntN(7) == 0 {
			read(1+random.IntN(3), 1+random.IntN(700))
		}
	}
	for after < harness.stamper.seqOf(agentId) {
		read(4, 1024)
	}
	if got.String() != sent.String() {
		t.Fatalf("the view read %d bytes of %d, or in another order", got.Len(), sent.Len())
	}
}

// A long answer of small deltas keeps the events before it in the log: it takes the place of its text, not of a delta each.
func TestHarnessViewLogKeepsEventsBeforeALongAnswer(t *testing.T) {
	harness := newHarnessEmitTestHarness(t, nil)
	view := harness.viewLog()
	agentId := NewId()
	mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventAgentStart))
	for range 3 * harness.settings.DaemonViewEventCount {
		mustEmit(t, harness, agentId, harnessTestDelta(0, "some words "))
	}
	if read := view.read(agentId, 0, 1, 1024); read.gap || len(read.events) != 1 || !strings.Contains(string(read.events[0]), string(HarnessEventAgentStart)) {
		t.Fatalf("the event before the answer is gone: gap %t, %d events", read.gap, len(read.events))
	}
}

// One agent's text wakes that agent's view and the view of every agent, and no view of another agent.
func TestHarnessViewLogWakesOnlyTheAgentsView(t *testing.T) {
	harness := newHarnessEmitTestHarness(t, nil)
	view := harness.viewLog()
	watched, other := NewId(), NewId()
	for _, agentId := range []Id{watched, other} {
		mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventAgentStart))
	}
	woken := func(changed <-chan struct{}) bool {
		select {
		case <-changed:
			return true
		default:
			return false
		}
	}
	read := view.read(watched, 1, 1, 1024)
	view.stateLock.Lock()
	every := view.changedWithLock()
	view.stateLock.Unlock()
	mustEmit(t, harness, other, harnessTestDelta(0, "text of another agent"))
	if woken(read.changed) {
		t.Error("another agent's text woke the view")
	}
	if !woken(every) {
		t.Error("the view of every agent slept through an event")
	}
	mustEmit(t, harness, watched, harnessTestDelta(0, "text"))
	if !woken(read.changed) {
		t.Error("the agent's own text did not wake its view")
	}
	read = view.read(watched, 2, 1, 1024)
	view.close(watched)
	if !woken(read.changed) {
		t.Error("the agent's close did not wake its view")
	}
}

// Joining a tick's deltas costs each delta its own size: a delta of a tick of 4096 allocates no more bytes than twice that
// of a tick of 64. Before, each join copied all the text before it.
func TestHarnessBatcherJoinsAtEachDeltasCost(t *testing.T) {
	bytesPerDelta := func(deltaCount int) float64 {
		result := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			batcher := NewHarnessEventBatcher(DefaultHarnessSettings(), newHarnessTestClock(), func(*HarnessEvent) {})
			agent := NewId().String()
			seq := uint64(0)
			for range b.N {
				for range deltaCount {
					seq += 1
					event := harnessTestDelta(0, "some words of text ")
					event.Agent, event.Seq = agent, seq
					batcher.Add(event)
				}
				batcher.Flush()
			}
		})
		return float64(result.AllocedBytesPerOp()) / float64(deltaCount)
	}
	short, long := bytesPerDelta(64), bytesPerDelta(4096)
	if 2*short < long {
		t.Errorf("a delta of a long tick allocates %.0f bytes, of a short one %.0f", long, short)
	}
}

// Keeping a delta for a view costs the same after 50,000 events as after 100.
func TestHarnessViewLogDeltaCostIsTheDeltas(t *testing.T) {
	allocs := func(entryCount int) float64 {
		harness := newHarnessEmitTestHarness(t, nil)
		harness.viewLog()
		agentId := NewId()
		for range entryCount {
			mustEmit(t, harness, agentId, NewHarnessEvent(HarnessEventTurnStart))
		}
		return testing.AllocsPerRun(2000, func() { mustEmit(t, harness, agentId, harnessTestDelta(0, "some words of text ")) })
	}
	short, long := allocs(100), allocs(50000)
	if short*1.1 < long || long*1.1 < short {
		t.Errorf("a delta makes %.0f allocations after 100 events and %.0f after 50,000", short, long)
	}
}

// A delta carries its nested event past every stage, and is parsed again where its member was set anew, as a restricted view
// does, or changed in place.
func TestHarnessDeltaIsWhatItsMemberSays(t *testing.T) {
	emitted := harnessStreamBenchDelta("secret words")
	nestedOf := func(event *HarnessEvent) string {
		nested, isDelta := harnessEventIsDelta(event)
		if !isDelta {
			t.Fatal("no delta")
		}
		return nested.Delta
	}
	read := &HarnessEvent{}
	encoded, err := emitted.Json()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, read); err != nil {
		t.Fatal(err)
	}
	for _, event := range []*HarnessEvent{emitted, emitted.Clone(), read} {
		if text := nestedOf(event); text != "secret words" {
			t.Errorf("the delta reads %q", text)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { harnessEventIsDelta(emitted) }); allocs != 0 {
		t.Errorf("%v allocations to look at a delta", allocs)
	}
	withheld := emitted.Clone()
	withheld.fields.set("assistantMessageEvent", (&HarnessAssistantMessageEvent{Type: HarnessAssistantEventTextDelta}).object())
	if text := nestedOf(withheld); text != "" {
		t.Errorf("a member set anew reads %q", text)
	}
	copy(emitted.fields.get("assistantMessageEvent")[bytes.Index(emitted.fields.get("assistantMessageEvent"), []byte("secret")):], "xxxxxx")
	if text := nestedOf(emitted); text != "xxxxxx words" {
		t.Errorf("a member changed in place reads %q", text)
	}
	if invalid := harnessStreamBenchDelta("a\xffb"); nestedOf(invalid) != "a\ufffdb" {
		t.Errorf("text that is not UTF-8 reads %q", nestedOf(invalid))
	}
}
