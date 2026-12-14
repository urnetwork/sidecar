//go:build !ios_extension && !sidecar_http && !js

// Exercises receiving already-stamped Work without installing a native producer.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const receiverFixtureTool = "fixture_report"

// One envelope from a model-free sender fixture. A nil plan is a wire clear.
func receiverFixtureWork(run Id, goal string) *HarnessEvent {
	var work map[string]any
	progress := map[string]any{"kind": "none", "fraction": nil}
	if goal != "" {
		work = map[string]any{
			"goal":  goal,
			"steps": []map[string]string{{"id": "check", "title": "Check the fixture", "state": "doing"}},
		}
		progress = map[string]any{"kind": "steps", "open": 1, "total": 1, "fraction": 0}
	}
	return newHarnessEventOf(harnessReceivedWorkUpdate, "run", run.String(), "work", work, "progress", progress)
}

// The SDK's actual HarnessEventBatcher owns this delivery boundary. A unit
// fixture supplies already-emitted envelopes so a missing native producer
// cannot disguise a rate bypass or a lost lifecycle event at this boundary.
func TestSdkHarnessWorkDeliveryBatchesByAgent(t *testing.T) {
	clock := newHarnessTestClock()
	var deliveryLock sync.Mutex
	var delivered []*HarnessEvent
	view := NewHarnessEventBatcher(DefaultHarnessSettings(), clock, func(event *HarnessEvent) {
		deliveryLock.Lock()
		defer deliveryLock.Unlock()
		delivered = append(delivered, event)
	})
	events := func() []*HarnessEvent {
		deliveryLock.Lock()
		defer deliveryLock.Unlock()
		return slices.Clone(delivered)
	}
	defer view.Close()

	type eventKey struct {
		agent string
		seq   uint64
	}
	entryId, supportId := NewId(), NewId()
	entryRun, supportRun := NewId(), NewId()
	workKeyJsons := map[eventKey]string{}
	lifecycleKeyJsons := map[eventKey]string{}
	sendWork := func(id Id, run Id, seq uint64, goal string) eventKey {
		t.Helper()
		event := receiverFixtureWork(run, goal)
		key := eventKey{agent: id.String(), seq: seq}
		event.Agent, event.Seq = key.agent, key.seq
		workKeyJsons[key] = harnessEventJson(t, event)
		view.Add(event)
		return key
	}
	sendLifecycle := func(seq uint64, callId string) {
		t.Helper()
		content := []*HarnessPiBlock{NewHarnessPiTextBlock("The fixture result committed.")}
		result := &HarnessToolResultPayload{Content: content}
		message := NewHarnessPiToolResultMessage(callId, receiverFixtureTool, content, nil, false, clock.Now().UnixMilli())
		for i, event := range []*HarnessEvent{
			NewHarnessToolExecutionEndEvent(callId, receiverFixtureTool, result, false, nil),
			NewHarnessMessageEndEvent(message),
		} {
			key := eventKey{agent: entryId.String(), seq: seq + uint64(i)}
			event.Agent, event.Seq = key.agent, key.seq
			lifecycleKeyJsons[key] = harnessEventJson(t, event)
			view.Add(event)
		}
	}
	checkWork := func(phase string, want ...eventKey) {
		t.Helper()
		got := map[eventKey]bool{}
		for _, event := range events() {
			if event.Type != harnessReceivedWorkUpdate {
				continue
			}
			key := eventKey{agent: event.Agent, seq: event.Seq}
			if !slices.Contains(want, key) || got[key] {
				t.Fatalf("%s: unexpected or repeated Work at agent %s sequence %d", phase, key.agent, key.seq)
			}
			if harnessEventJson(t, event) != workKeyJsons[key] {
				t.Fatalf("%s: Work lost its run, plan or progress", phase)
			}
			got[key] = true
		}
		if len(got) != len(want) {
			t.Fatalf("%s: got %d Work updates, want %d", phase, len(got), len(want))
		}
	}

	first := sendWork(entryId, entryRun, 1, "First accepted plan")
	sendLifecycle(2, "first")
	sendWork(entryId, entryRun, 4, "Intermediate accepted plan")
	clock.Advance(173 * time.Millisecond)
	sendLifecycle(5, "intermediate")
	latest := sendWork(entryId, entryRun, 7, "Latest accepted plan")
	sendLifecycle(8, "latest")
	support := sendWork(supportId, supportRun, 1, "Independent support plan")
	checkWork("same-agent lifecycle must not flush held Work", first, support)

	clock.Advance(326 * time.Millisecond)
	checkWork("the entry's first interval has not expired", first, support)
	clock.Advance(time.Millisecond)
	checkWork("only the latest pending Work is due", first, support, latest)

	clear := sendWork(entryId, entryRun, 10, "")
	sendLifecycle(11, "clear")
	clock.Advance(499 * time.Millisecond)
	checkWork("lifecycle must not let a clear bypass the next interval", first, support, latest)
	clock.Advance(time.Millisecond)
	checkWork("the next interval also delivers an explicit clear", first, support, latest, clear)

	// The producer chooses how to interleave different kinds before it
	// stamps them. Delivery preserves each agent's surviving sequence.
	lastAgentSeqs := map[string]uint64{}
	seen := map[eventKey]bool{}
	for _, event := range events() {
		if event.Seq <= lastAgentSeqs[event.Agent] {
			t.Fatalf("SDK delivery moved agent %s backwards from sequence %d to %d (%s)",
				event.Agent, lastAgentSeqs[event.Agent], event.Seq, event.Type)
		}
		lastAgentSeqs[event.Agent] = event.Seq
		if event.Type == harnessReceivedWorkUpdate {
			continue
		}
		key := eventKey{agent: event.Agent, seq: event.Seq}
		want, known := lifecycleKeyJsons[key]
		if !known || seen[key] || want != harnessEventJson(t, event) {
			t.Fatalf("ordinary lifecycle event %s sequence %d was repeated, changed or foreign", event.Type, key.seq)
		}
		seen[key] = true
	}
	if len(seen) != len(lifecycleKeyJsons) {
		t.Fatalf("got %d of %d original ordinary lifecycle events", len(seen), len(lifecycleKeyJsons))
	}
}

// Run Close against a stopped clock. Its real deadline is only a guard
// against a stuck implementation, never how eligibility is decided.
func closeFixtureWorkFeed(t *testing.T, clock *harnessTestClock, closeFeed func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		closeFeed()
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-done:
	case <-ctx.Done():
		clock.Advance(time.Second)
		t.Fatal("terminal close waited for a future live Work window")
	}
}

// Flush is not a rate bypass. A terminal Close can drain a Work already
// due even when its timer has not run, with ordinary frames in order either way.
func TestSdkHarnessWorkWindowFlushAndClose(t *testing.T) {
	for _, due := range []bool{false, true} {
		name := "rate-limited"
		if due {
			name = "already-due"
		}
		t.Run(name, func(t *testing.T) {
			clock := newHarnessTestClock()
			var logLock sync.Mutex
			var log []*HarnessEvent
			view := NewHarnessEventBatcher(DefaultHarnessSettings(), clock, func(event *HarnessEvent) {
				logLock.Lock()
				defer logLock.Unlock()
				log = append(log, event)
			})
			id, run := NewId(), NewId()
			add := func(seq uint64, event *HarnessEvent) {
				event.Agent, event.Seq = id.String(), seq
				view.Add(event)
			}
			snapshot := func(goal string) *HarnessEvent {
				return receiverFixtureWork(run, goal)
			}
			ordinary := func(callId string) *HarnessEvent {
				return NewHarnessToolExecutionEndEvent(callId, receiverFixtureTool, &HarnessToolResultPayload{
					Content: []*HarnessPiBlock{NewHarnessPiTextBlock(callId)},
				}, false, nil)
			}
			check := func(want ...*HarnessEvent) {
				t.Helper()
				logLock.Lock()
				defer logLock.Unlock()
				if !slices.EqualFunc(log, want, func(got, expected *HarnessEvent) bool {
					return harnessEventJson(t, got) == harnessEventJson(t, expected)
				}) {
					var got []uint64
					for _, event := range log {
						got = append(got, event.Seq)
					}
					t.Fatalf("unexpected Work/ordinary delivery sequence: %v", got)
				}
			}

			first, latest, tracked := snapshot("First"), snapshot("Latest"), ordinary("latest")
			add(1, first)
			add(2, latest)
			add(3, tracked)
			view.Flush()
			check(first)
			clock.Advance(500 * time.Millisecond)
			check(first, latest, tracked)

			clear := receiverFixtureWork(run, "")
			note := ordinary("clear")
			add(4, clear)
			add(5, note)
			view.Flush()
			check(first, latest, tracked)
			if due {
				// Simulate a clock past the deadline before its timer goroutine
				// can take the delivery lock. Advance would dispatch the timer.
				clock.stateLock.Lock()
				clock.now = clock.now.Add(500 * time.Millisecond)
				clock.stateLock.Unlock()
			}
			closeFixtureWorkFeed(t, clock, view.Close)
			want := []*HarnessEvent{first, latest, tracked}
			if due {
				if !bytes.Equal(clear.Field("work"), []byte("null")) {
					t.Fatal("the terminal due update was not an explicit clear")
				}
				want = append(want, clear)
			}
			want = append(want, note)
			check(want...)
			clock.Advance(time.Second)
			add(6, ordinary("closed"))
			view.Flush()
			view.Close()
			check(want...)
		})
	}
}

// A large fixed-clock burst cannot make the stamped suffix grow past either
// bound. Its full non-droppable message and pending clear still reach the view.
func TestSdkHarnessWorkWindowBoundsOrdinarySuffix(t *testing.T) {
	for _, tc := range []struct {
		name      string
		count     int
		byteCount int64
	}{
		{"count", 8, 1024 * 1024},
		{"bytes", 100, 3072},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newHarnessTestClock()
			settings := DefaultHarnessSettings()
			settings.EventSubscriberBufferCount = tc.count
			settings.WorkEventSuffixByteCount = tc.byteCount
			var delivered []*HarnessEvent
			view := NewHarnessEventBatcher(settings, clock, func(event *HarnessEvent) { delivered = append(delivered, event) })
			defer view.Close()
			id, run := NewId(), NewId()
			send := func(seq uint64, event *HarnessEvent) {
				t.Helper()
				event.Agent, event.Seq = id.String(), seq
				if err := view.AddChecked(event); err != nil {
					t.Fatal(err)
				}
			}
			send(1, receiverFixtureWork(run, "First plan"))
			send(2, receiverFixtureWork(run, ""))
			const burst = 10000
			delta := strings.Repeat("x", 480)
			for i := uint64(3); i < burst+3; i++ {
				send(i, NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: HarnessAssistantEventTextDelta, Delta: delta}))
				if tc.count < view.workSuffixCount || tc.byteCount < view.workSuffixByteCount {
					t.Fatalf("the 500ms suffix exceeded its %s bound at frame %d", tc.name, i)
				}
				if i < 2*uint64(tc.count)+4 || i == burst+2 {
					// Compare actual retained frames independently of the accounting.
					held := view.agents[id.String()].workSuffix
					wireBytes := int64(0)
					for _, frame := range held {
						wireBytes += int64(len(harnessEventJson(t, frame.event)))
					}
					if len(held) != view.workSuffixCount || tc.count < len(held) ||
						tc.byteCount < wireBytes || view.workSuffixByteCount < wireBytes {
						t.Fatalf("the %s accounting missed retained payload at frame %d", tc.name, i)
					}
				}
			}
			if got := view.workSuffixCount; got == 0 || burst <= got {
				t.Fatalf("fixed-clock fixture did not exercise trimming: retained %d of %d", got, burst)
			}
			final := NewHarnessMessageEndEvent(NewHarnessPiAssistantMessage(&HarnessPiAssistant{
				Content: []*HarnessPiBlock{NewHarnessPiTextBlock("The authoritative whole answer.")},
			}))
			send(burst+3, final)
			if len(delivered) != 1 {
				t.Fatal("delta pressure sent the pending clear or its ordinary suffix early")
			}
			clock.Advance(500 * time.Millisecond)
			if len(delivered) < 3 || delivered[1].Seq != 2 ||
				!bytes.Equal(delivered[1].Field("work"), []byte("null")) ||
				harnessEventJson(t, delivered[len(delivered)-1]) != harnessEventJson(t, final) ||
				view.workSuffixCount != 0 || view.workSuffixByteCount != 0 {
				t.Fatal("trimming deltas lost the pending clear, full message or suffix accounting")
			}
			for i := 1; i < len(delivered); i++ {
				if delivered[i].Seq <= delivered[i-1].Seq {
					t.Fatal("the bounded suffix reordered retained ordinary frames")
				}
			}
		})
	}
}

// A feed that cannot retain non-droppable frames ends explicitly. It never
// breaks ordering or starts publishing its old Work when time later moves.
func TestSdkHarnessWorkWindowOverflowEndsFeed(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.EventSubscriberBufferCount = 2
	clock := newHarnessTestClock()
	var delivered []*HarnessEvent
	view := NewHarnessEventBatcher(settings, clock, func(event *HarnessEvent) { delivered = append(delivered, event) })
	defer view.Close()
	id, run := NewId(), NewId()
	send := func(seq uint64, event *HarnessEvent) error {
		event.Agent, event.Seq = id.String(), seq
		return view.AddChecked(event)
	}
	for seq := uint64(1); seq <= 4; seq++ {
		var event *HarnessEvent
		if seq < 3 {
			event = receiverFixtureWork(run, "")
		} else {
			event = NewHarnessEvent(HarnessEventAgentSettled)
		}
		if err := send(seq, event); err != nil {
			t.Fatal(err)
		}
	}
	if err := send(5, NewHarnessEvent(HarnessEventAgentSettled)); !errors.Is(err, ErrHarnessEventBatcherOverflow) {
		t.Fatalf("irreducible overflow did not close and report the end of the feed: %v", err)
	}
	clock.Advance(time.Second)
	if err := send(6, NewHarnessEvent(HarnessEventAgentSettled)); err != nil {
		t.Fatal(err)
	}
	if !view.closed || len(delivered) != 1 || delivered[0].Seq != 1 || view.workSuffixCount != 0 || view.workSuffixByteCount != 0 {
		t.Fatal("the closed feed retained or delivered events past the overflow")
	}
}

// A timer already dispatched before Work flushed its old delta must not
// consume the replacement delta or clear the new timer's ownership.
func TestSdkHarnessWorkWindowIgnoresOldDeltaTimer(t *testing.T) {
	clock := newHarnessTestClock()
	var sequences []uint64
	view := NewHarnessEventBatcher(DefaultHarnessSettings(), clock, func(event *HarnessEvent) {
		sequences = append(sequences, event.Seq)
	})
	defer view.Close()
	id, run := NewId(), NewId()
	add := func(seq uint64, event *HarnessEvent) {
		event.Agent, event.Seq = id.String(), seq
		view.Add(event)
	}
	delta := func(text string) *HarnessEvent {
		return NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: HarnessAssistantEventTextDelta, Delta: text})
	}
	add(1, delta("first"))
	add(2, delta("held"))
	clock.stateLock.Lock()
	if len(clock.timers) != 1 {
		clock.stateLock.Unlock()
		t.Fatal("the original delta timer was not armed")
	}
	old := clock.timers[0]
	clock.now = old.at
	clock.timers = nil
	clock.stateLock.Unlock()

	add(3, receiverFixtureWork(run, ""))
	add(4, delta("later"))
	if !slices.Equal(sequences, []uint64{1, 2, 3}) {
		t.Fatal("Work did not drain only the preceding delta before its own frame")
	}
	old.fire(old.at)
	if !slices.Equal(sequences, []uint64{1, 2, 3}) {
		t.Fatal("a stale delta timer released a newly rate-limited frame")
	}
	clock.Advance(time.Second / 30)
	if !slices.Equal(sequences, []uint64{1, 2, 3, 4}) {
		t.Fatal("the fresh delta timer did not deliver its own frame")
	}
}

// A local view can reduce the incoming rate independently of the release
// default without losing a pending clear.
func TestHarnessWorkReceiverUsesOwnerCadence(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.WorkEventInterval = 750 * time.Millisecond
	clock := newHarnessTestClock()
	id, run := NewId(), NewId()
	var sent []*HarnessEvent
	view := NewHarnessEventBatcher(settings, clock, func(event *HarnessEvent) { sent = append(sent, event) })
	defer view.Close()
	for i, goal := range []string{"First", ""} {
		event := receiverFixtureWork(run, goal)
		event.Agent, event.Seq = id.String(), uint64(i+1)
		view.Add(event)
	}
	if len(sent) != 1 || sent[0].Seq != 1 {
		t.Fatal("the receiving view did not give its first snapshot immediately")
	}
	clock.Advance(749 * time.Millisecond)
	if len(sent) != 1 {
		t.Fatal("the receiving view ignored its slower interval")
	}
	clock.Advance(time.Millisecond)
	if len(sent) != 2 || sent[1].Seq != 2 || !bytes.Equal(sent[1].Field("work"), []byte("null")) {
		t.Fatal("the receiving view did not deliver the latest clear at its own deadline")
	}
}

// Wire receipt does not add native Work tools, a local Work emitter, or a
// new status field. The regular writer and another device keep the base line.
func TestHarnessWorkReceiverLeavesNativeStatusAndToolsInactive(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, harnessToolSpecs, nil)
	for _, name := range []string{"work_plan", "work_items"} {
		_, declared := harnessToolSpecs[name]
		agentTool := slices.ContainsFunc(AgentToolSpecs(), func(spec *AgentToolSpec) bool { return spec.Name == name })
		if declared || agentTool || slices.Contains(world.harness.Settings().SmallToolNames, name) {
			t.Fatalf("a receiver-only build registered %s", name)
		}
		for _, profile := range []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave} {
			if _, _, enabled := world.harness.tools.Tool(name, profile); enabled {
				t.Fatalf("a receiver-only build served %s in %s", name, profile)
			}
		}
		if _, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{
			Model: harnessTestModel, Tools: []string{name},
		}); !errors.Is(err, ErrHarnessToolOutsideProfile) {
			t.Fatalf("native admission did not refuse %s: %v", name, err)
		}
	}

	agent := world.agent(t, &HarnessAgentSpec{Name: "receiver"})
	snapshot := receiverFixtureWork(agent.Run().Id(), "A private plan from the test wire")
	snapshot.Agent, snapshot.Seq = agent.Id().String(), 1
	wire, err := snapshot.Json()
	if err != nil {
		t.Fatal(err)
	}
	received := &HarnessEvent{}
	if err := json.Unmarshal(wire, received); err != nil {
		t.Fatal(err)
	}
	if HarnessEventTypeRegistered(harnessReceivedWorkUpdate) {
		t.Fatal("the incoming Work name became a native producer type")
	}
	if err := world.harness.Emit(agent.Id(), received); !errors.Is(err, ErrHarnessEventUnregistered) {
		t.Fatalf("the native emitter accepted received-only Work: %v", err)
	}
	var observed []*HarnessEvent
	view := NewHarnessEventBatcher(DefaultHarnessSettings(), world.clock, func(event *HarnessEvent) {
		observed = append(observed, event)
	})
	defer view.Close()
	view.Add(received)
	if len(observed) != 1 || harnessEventJson(t, observed[0]) != string(wire) {
		t.Fatal("refusing native Work emissions broke receipt of the same wire envelope")
	}

	if _, exists := reflect.TypeFor[AgentStatus]().FieldByName("Work"); exists {
		t.Fatal("the receiver-only build exposed an expanded native status type")
	}
	statusEnv := newTestAgentStatusEnv(t)
	status := statusEnv.working("Check the stock current status")
	status.RunId = agent.Run().Id()
	if statusEnv.world.settings.StatusMaxByteCount != 2*1024 {
		t.Fatal("receiving Work changed the legacy status size contract")
	}
	if err := statusEnv.laptop.WriteStatus(ctx, &AgentStatusWrite{Name: "fix", Status: status, Tainted: true}); err != nil {
		t.Fatal(err)
	}
	repo := statusEnv.world.agentsRepo()
	stored := func() *testAgentsVersion {
		statusEnv.world.stateLock.Lock()
		defer statusEnv.world.stateLock.Unlock()
		return repo.newest(agentStatusPath("fix"))
	}()
	want := fmt.Sprintf(`{"state":"working","activity":"Check the stock current status","task":"the limiter","updated":%q,"run_id":%q}`+"\n",
		status.Updated.UTC().Truncate(time.Second).Format(time.RFC3339), fmt.Sprintf("%x", status.RunId[:]))
	if stored == nil || string(stored.data) != want || !stored.tainted || stored.signer != statusEnv.world.laptop ||
		statusEnv.statusVersions("fix") != 1 {
		t.Fatal("the native writer did not preserve the exact legacy status bytes and writer/taint metadata")
	}
	read, err := statusEnv.phone.Status(ctx, "fix")
	if err != nil || read == nil || read.Status == nil || read.Status.RunId != status.RunId ||
		read.State != AgentStateWorking || read.Trusted || read.WriterSidecarId != statusEnv.world.laptop {
		t.Fatalf("the other device did not read the ordinary tainted status: %v", err)
	}

	invalid := *status
	invalid.Activity = strings.Repeat("x", statusEnv.world.settings.StatusActivityCharCount+1)
	if err := statusEnv.laptop.WriteStatus(ctx, &AgentStatusWrite{Name: "fix", Status: &invalid}); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatalf("the native writer did not reject invalid status: %v", err)
	}
	statusPath := agentStatusPath("fix")
	statusEnv.world.stateLock.Lock()
	still := repo.newest(statusPath)
	statusEnv.world.stateLock.Unlock()
	if still == nil || still.version != stored.version || still.pushId != stored.pushId ||
		string(still.data) != want || statusEnv.statusVersions("fix") != 1 {
		t.Fatal("a rejected status write moved or changed the existing head")
	}

	// Adjacent complete JSON wires with no change in the parsed fields. The
	// fixture inserts bytes downstream of the production encoder so the
	// reader must encounter the exact on-file sizes.
	const legacyCap = 2 * 1024
	near := append([]byte(want), bytes.Repeat([]byte(" "), legacyCap-len(want))...)
	over := append(bytes.Clone(near), ' ')
	if len(near) != legacyCap || len(over) != legacyCap+1 || !json.Valid(near) || !json.Valid(over) {
		t.Fatal("legacy cap fixture did not produce valid adjacent-size JSON")
	}
	if line, err := ParseAgentStatus(near, statusEnv.world.settings); err != nil || line == nil ||
		line.RunId != status.RunId || line.Activity != status.Activity {
		t.Fatalf("the exact-cap status did not parse with the existing fields: %v", err)
	}
	if _, err := ParseAgentStatus(over, statusEnv.world.settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatalf("the above-cap wire was not rejected by the existing decoder: %v", err)
	}
	seedWire := func(body []byte) uint64 {
		statusEnv.world.stateLock.Lock()
		defer statusEnv.world.stateLock.Unlock()
		return repo.putAs(stored.signer, statusPath, body, stored.tainted, stored.agentId)
	}
	nearVersion := seedWire(near)
	atCap, err := statusEnv.phone.Status(ctx, "fix")
	if err != nil || atCap == nil || atCap.Version != nearVersion || atCap.Status == nil ||
		atCap.Status.RunId != status.RunId || atCap.Trusted || atCap.WriterSidecarId != stored.signer {
		t.Fatalf("the other device did not take the exact-cap status: %v", err)
	}
	overVersion := seedWire(over)
	after, err := statusEnv.phone.Status(ctx, "fix")
	if err != nil || after == nil || after.Version != nearVersion || after.Status == nil ||
		after.Status.RunId != status.RunId || after.Status.Activity != status.Activity ||
		!slices.Equal(after.PassedOver, []uint64{overVersion}) || statusEnv.statusVersions("fix") != 3 {
		t.Fatalf("the above-cap stored wire displaced or rewrote the last readable status: %v", err)
	}
}
