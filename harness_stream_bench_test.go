//go:build !ios_extension && !sidecar_http

// The cost of a run's live text in the core, from an event's Emit to a view (DESIGN-COMPUTE §7.6's delivery, §7.11):
// what one delta costs the emitting goroutine at several session lengths, what a tick's fold costs, what a slow
// subscriber loses, and how many views of other agents one agent's delta wakes. All data is synthetic.
//
//	go test -run '^$' -bench HarnessStream -benchmem .

package sidecar

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The text of one benchmark delta: a few tokens.
const harnessStreamBenchText = "some words of text "

// The session lengths the benchmarks compare, in entries.
var harnessStreamBenchEntryCounts = []int{100, 5000, 50000}

// A text delta of content block 0.
func harnessStreamBenchDelta(text string) *HarnessEvent {
	return NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: HarnessAssistantEventTextDelta, Delta: text})
}

// A whole assistant message of text.
func harnessStreamBenchEnd(text string) *HarnessEvent {
	return NewHarnessMessageEndEvent(NewHarnessPiAssistantMessage(&HarnessPiAssistant{
		Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text)}, Api: HarnessPiApi, Provider: "local", Model: "local-test-model-high",
		StopReason: HarnessPiStopStop, TimestampMs: 1_800_000_000_000,
	}))
}

// A Harness that only emits.
func newHarnessStreamBench(b *testing.B, settings *HarnessSettings) *Harness {
	b.Helper()
	if settings == nil {
		settings = DefaultHarnessSettings()
	}
	harness := &Harness{settings: settings, stamper: newHarnessEventStamper(), subscribers: newHarnessSubscribers(settings, nil), agents: map[Id]*harnessAgent{}}
	b.Cleanup(harness.subscribers.close)
	return harness
}

// One delta emitted with a view's log and one subscriber, after a session of entryCount entries.
func BenchmarkHarnessStreamEmitDelta(b *testing.B) {
	for _, entryCount := range harnessStreamBenchEntryCounts {
		b.Run(fmt.Sprintf("entries=%d", entryCount), func(b *testing.B) {
			harness := newHarnessStreamBench(b, nil)
			harness.viewLog()
			unsubscribe := harness.Subscribe(func(*HarnessEvent) {})
			defer unsubscribe()
			agentId := NewId()
			for range entryCount {
				if err := harness.Emit(agentId, harnessStreamBenchEnd("an earlier answer of the session")); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := harness.Emit(agentId, harnessStreamBenchDelta(harnessStreamBenchText)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// One tick's deltas folded into the one event it sends, on a clock that stands still. The figure is a delta's.
func BenchmarkHarnessStreamFold(b *testing.B) {
	for _, deltaCount := range []int{16, 256, 4096} {
		b.Run(fmt.Sprintf("deltas=%d", deltaCount), func(b *testing.B) {
			clock := newHarnessTestClock()
			sent := 0
			batcher := NewHarnessEventBatcher(DefaultHarnessSettings(), clock, func(event *HarnessEvent) {
				sent += len(event.AssistantMessageEvent().Delta)
			})
			agent := NewId().String()
			seq := uint64(0)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				for range deltaCount {
					seq += 1
					event := harnessStreamBenchDelta(harnessStreamBenchText)
					event.Agent, event.Seq = agent, seq
					batcher.Add(event)
				}
				batcher.Flush()
			}
			b.StopTimer()
			if want := b.N * deltaCount * len(harnessStreamBenchText); sent != want {
				b.Fatalf("%d bytes sent of %d", sent, want)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*deltaCount), "ns/delta")
		})
	}
}

// 200 agents stream at once, a view polling each: how often the poll of one agent wakes for another's event, for each
// event of its own.
func BenchmarkHarnessStreamViewWakes(b *testing.B) {
	const agentCount = 200
	harness := newHarnessStreamBench(b, nil)
	view := harness.viewLog()
	agentIds := []Id{}
	for range agentCount {
		agentIds = append(agentIds, NewId())
	}
	watched := agentIds[0]
	// the watched agent is known to the view
	if err := harness.Emit(watched, harnessStreamBenchDelta(harnessStreamBenchText)); err != nil {
		b.Fatal(err)
	}
	wakes, idleWakes := 0, 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		read := view.read(watched, harness.stamper.seqOf(watched), 1, 1024)
		agentId := agentIds[i%agentCount]
		if err := harness.Emit(agentId, harnessStreamBenchDelta(harnessStreamBenchText)); err != nil {
			b.Fatal(err)
		}
		select {
		case <-read.changed:
			wakes += 1
			if agentId != watched {
				idleWakes += 1
			}
		default:
		}
	}
	b.ReportMetric(float64(idleWakes)/float64(max(1, wakes-idleWakes)), "idle-wakes/wake")
}

// A view reading the newest event of a full log.
func BenchmarkHarnessStreamViewRead(b *testing.B) {
	for _, heldCount := range []int{100, 4096} {
		b.Run(fmt.Sprintf("held=%d", heldCount), func(b *testing.B) {
			harness := newHarnessStreamBench(b, nil)
			view := harness.viewLog()
			agentId := NewId()
			for range heldCount {
				if err := harness.Emit(agentId, harnessStreamBenchEnd("an earlier answer of the session")); err != nil {
					b.Fatal(err)
				}
			}
			after := harness.stamper.seqOf(agentId) - 1
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if read := view.read(agentId, after, 512, 4*1024*1024); len(read.events) != 1 {
					b.Fatalf("%d events", len(read.events))
				}
			}
		})
	}
}

// The text a subscriber misses where it stands still while an answer of answerByteCount streams, as a phone's main
// thread does under load, and what its queue holds meanwhile.
func BenchmarkHarnessStreamSlowSubscriber(b *testing.B) {
	for _, answerByteCount := range []int{64 * 1024, 1024 * 1024} {
		b.Run(fmt.Sprintf("answer=%dKiB", answerByteCount/1024), func(b *testing.B) {
			deltaCount := answerByteCount / len(harnessStreamBenchText)
			lost, held := 0, uint64(0)
			for range b.N {
				harness := newHarnessStreamBench(b, nil)
				gate := make(chan struct{})
				done := make(chan struct{})
				got := 0
				first := sync.Once{}
				unsubscribe := harness.Subscribe(func(event *HarnessEvent) {
					first.Do(func() { <-gate })
					if nested := event.AssistantMessageEvent(); nested != nil {
						got += len(nested.Delta)
					}
					if event.Type == HarnessEventAgentSettled {
						close(done)
					}
				})
				before, after := runtime.MemStats{}, runtime.MemStats{}
				runtime.GC()
				runtime.ReadMemStats(&before)
				agentId := NewId()
				for range deltaCount {
					if err := harness.Emit(agentId, harnessStreamBenchDelta(harnessStreamBenchText)); err != nil {
						b.Fatal(err)
					}
				}
				runtime.GC()
				runtime.ReadMemStats(&after)
				held = max(held, after.HeapAlloc-min(before.HeapAlloc, after.HeapAlloc))
				close(gate)
				// the end is not sent until the queue has room: a subscriber full of anything else is dropped
				for harness.subscribers.waiting() != 0 {
					time.Sleep(time.Millisecond)
				}
				if err := harness.Emit(agentId, NewHarnessEvent(HarnessEventAgentSettled)); err != nil {
					b.Fatal(err)
				}
				<-done
				unsubscribe()
				lost += deltaCount*len(harnessStreamBenchText) - got
			}
			b.ReportMetric(float64(lost)/float64(b.N), "lost-bytes")
			b.ReportMetric(float64(held), "held-bytes")
		})
	}
}

// A tool output of 10 MiB emitted with a view's log: what the log keeps of it, and what the emit costs.
func BenchmarkHarnessStreamToolOutput(b *testing.B) {
	text := strings.Repeat("a line of a long tool output\n", 10*1024*1024/29)
	for range b.N {
		harness := newHarnessStreamBench(b, nil)
		view := harness.viewLog()
		agentId := NewId()
		event := NewHarnessToolExecutionEndEvent("call-1", "bash", &HarnessToolResultPayload{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text)}}, false, nil)
		if err := harness.Emit(agentId, event); err != nil {
			b.Fatal(err)
		}
		read := view.read(agentId, 0, 512, 4*1024*1024)
		if len(read.events) != 1 {
			b.Fatalf("%d events", len(read.events))
		}
		b.ReportMetric(float64(len(read.events[0])), "kept-bytes")
	}
}

// The events a subscriber's queues hold now, for the benchmarks.
func (self *harnessSubscribers) waiting() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, subscriber := range self.idSubs {
		waiting, _ := subscriber.queue.Waiting()
		count += waiting
	}
	return count
}
