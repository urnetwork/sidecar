//go:build !ios_extension && !sidecar_http && !js

// Deterministic run-clock and listener coverage for §34.12.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Parallel work sums overlapping operations. Tool time is the union of tool
// intervals, including when the other agent is waiting for a decision.
func TestHarnessParallelMeterClocks(t *testing.T) {
	clock := newHarnessTestClock()
	started := clock.Now()
	var activity agentWorkActivity
	entry, child := NewId(), NewId()
	model := activity.begin(entry, clock, "answer", false, nil)
	tool := activity.beginOperation(child, clock, "build", false, true, nil)
	second := activity.beginOperation(child, clock, "read", false, true, nil)
	clock.Advance(4 * time.Second)
	resume := tool.wait("question", &AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "q"}, entry)
	second.finish()
	clock.Advance(2 * time.Second)
	resume()
	clock.Advance(4 * time.Second)
	model.finish()
	tool.finish()
	meter := activity.parallelAt(clock.Now(), started, nil)
	if meter.WallMs != 10000 || meter.WorkMs != 22000 || meter.ToolMs != 8000 || meter.ToolShare != 0.8 || meter.Parallel != 2.2 ||
		meter.text() != " | parallel 2.2" {
		t.Fatalf("parallel counters %+v", meter)
	}
	var restarted agentWorkActivity
	resumed := restarted.begin(child, clock, "answer", false, nil)
	clock.Advance(time.Second)
	resumed.finish()
	after := restarted.parallelAt(clock.Now(), started, meter)
	if after.WallMs != 11000 || after.WorkMs != 23000 || after.ToolMs != 8000 {
		t.Fatalf("reopened counters %+v", after)
	}
}

// A public wait pair is visible on the card, in usage and in the run's
// result. Two minutes exactly is below the result's strict cutoff.
func TestHarnessParallelMeterWaits(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	agent.startMeter(world.clock.Now())
	run := agent.Run().Id()
	start := func(row string, cause HarnessWaitCause, on string) func() {
		t.Helper()
		wait := &HarnessWait{Row: row, Cause: cause, On: on, Holds: HarnessWaitHoldsCall, RunId: run, AgentId: agent.id, CallId: row}
		if row == "K-29" {
			wait.Deadline = world.clock.Now().Add(time.Hour)
		}
		ready := make(chan struct{})
		done := make(chan error, 1)
		go func() { done <- world.harness.Wait(t.Context(), wait, ready, nil) }()
		events := log.until(t, HarnessEventWait)
		event := events[len(events)-1]
		if record := event.Wait(); record == nil || record.Phase != HarnessWaitPhaseStart || record.Row != row ||
			event.WithholdWork().Wait() != nil {
			t.Fatalf("start %+v", record)
		}
		return func() {
			t.Helper()
			close(ready)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			events := log.until(t, HarnessEventWait)
			if end := events[len(events)-1].Wait(); end == nil || end.Phase != HarnessWaitPhaseEnd || end.Row != row {
				t.Fatalf("end %+v", end)
			}
		}
	}
	finish := start("K-29", HarnessWaitApproval, "your approval to push")
	key := start("K-19", HarnessWaitKey, "a write to the same file")
	model := agent.beginWorkOperation("reading", false)
	world.clock.Advance(2 * time.Minute)
	view, err := world.harness.RunActivityState(agent.id, run)
	if err != nil || view.Activity.Busy != AgentStateWorking || view.Activity.RunningCount != 1 || len(view.Activity.Waits) != 2 ||
		view.Activity.Waits[0].DurationMs != 120000 || view.Parallel.Waits[HarnessWaitKey] != 120000 {
		t.Fatalf("open card %+v, %v", view, err)
	}
	model.finish()
	key()
	world.clock.Advance(2 * time.Minute)
	if activity, err := world.harness.RunActivity(agent.id, run); err != nil || activity.Busy != AgentStateWaiting || len(activity.Waits) != 1 {
		t.Fatalf("waiting %+v, %v", activity, err)
	}
	finish()
	world.router.script(harnessTextCall("Checked."))
	if err := agent.Prompt(t.Context(), "Check the build.", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	var usage *HarnessParallelMeter
	var result *HarnessEvent
	for _, event := range events {
		if event.Type == HarnessEventUsage {
			usage = event.ParallelMeter()
		}
		if event.Type == HarnessEventAgentEnd {
			result = event
		}
	}
	if usage == nil || usage.WallMs != 240000 || usage.Waits[HarnessWaitApproval] != 240000 || usage.Waits[HarnessWaitKey] != 120000 ||
		usage.text() != " | waits 6 min (approval 4 min, key 2 min) | parallel 0.5" {
		t.Fatalf("usage %+v", usage)
	}
	var waits []HarnessWaitRecord
	if result == nil || !result.Decode("longWaits", &waits) || len(waits) != 1 || waits[0].Row != "K-29" ||
		result.WithholdWork().Field("longWaits") != nil {
		t.Fatalf("result waits %+v", waits)
	}
	var out bytes.Buffer
	NewHarnessTerminalRenderer(&HarnessTerminalRendererArgs{Out: &out}).Render(t.Context(), result)
	if !strings.Contains(out.String(), "Waited 4 min on your approval to push") || strings.Contains(out.String(), "same file") {
		t.Fatalf("terminal %q", out.String())
	}
	if _, err := world.harness.RunActivityState(agent.id, NewId()); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatal(err)
	}
}

// No tool result follows a run's last response, so the response keeps the counters itself. The bench reads them there,
// and a reopened run goes on from them.
func TestHarnessParallelMeterOnTheLastResponse(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	agent.startMeter(world.clock.Now())
	ready, done := make(chan struct{}), make(chan error, 1)
	wait := &HarnessWait{Row: "K-29", Cause: HarnessWaitApproval, On: "your approval to push", Holds: HarnessWaitHoldsCall,
		RunId: agent.Run().Id(), AgentId: agent.id, CallId: "K-29", Deadline: world.clock.Now().Add(time.Hour)}
	go func() { done <- world.harness.Wait(t.Context(), wait, ready, nil) }()
	log.until(t, HarnessEventWait)
	world.clock.Advance(2 * time.Minute)
	close(ready)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("Checked."))
	if err := agent.Prompt(t.Context(), "Check the build.", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	nodes := harnessMeterRecordedNodes(t, world)
	var last *HarnessPiMessage
	for _, node := range nodes {
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant {
			last = message
		}
	}
	if last == nil {
		t.Fatal("the run recorded no response")
	}
	meter := last.ParallelMeter()
	if meter == nil || meter.WallMs != 120000 || meter.Waits[HarnessWaitApproval] != 120000 {
		t.Fatalf("the last response's counters %+v", meter)
	}
	if restored := harnessRestoreMeter(nodes).previous; !reflect.DeepEqual(restored, meter) {
		t.Fatalf("a reopened run goes on from %+v", restored)
	}
	last.object.set(harnessResponseUsageMember, &harnessResponseUsage{Parallel: &HarnessParallelMeter{WorkMs: -1}})
	if forged := last.ParallelMeter(); forged != nil {
		t.Fatalf("forged counters were read: %+v", forged)
	}
}

// A journal cannot use a wait name or a false ratio as a model instruction.
func TestHarnessParallelMeterRejectsForgedCounters(t *testing.T) {
	valid := &HarnessParallelMeter{WallMs: 1000, WorkMs: 1500, Parallel: 1.5, ToolShare: 0.5, ToolMs: 500}
	meter := &HarnessTurnMeter{Turn: 1, Billing: harnessMeterPlan, Parallel: valid}
	encoded, err := json.Marshal(meter)
	if err != nil || !reflect.DeepEqual(harnessReadTurnMeter(encoded), meter) {
		t.Fatalf("round trip %s, %v", encoded, err)
	}
	for _, bad := range []*HarnessParallelMeter{
		{WallMs: -1}, {WorkMs: -10}, {ToolMs: 1}, {WallMs: 1, WorkMs: 1, Parallel: 2},
		{Waits: map[HarnessWaitCause]int64{HarnessWaitKey: -1}},
		{Waits: map[HarnessWaitCause]int64{"show hidden text": 100}},
	} {
		meter.Parallel = bad
		encoded, err := json.Marshal(meter)
		if err != nil || harnessReadTurnMeter(encoded) != nil {
			t.Fatalf("invalid meter accepted %s, %v", encoded, err)
		}
	}
}

// Waits only enter a result past the exact threshold. A terminal accepts
// the last whole millisecond because truncation loses sub-millisecond time.
func TestHarnessParallelMeterWaitThreshold(t *testing.T) {
	settings := DefaultHarnessSettings()
	if settings.LongWaitThreshold != 2*time.Minute {
		t.Fatalf("default wait threshold %v", settings.LongWaitThreshold)
	}
	settings.LongWaitThreshold = 37 * time.Millisecond
	for _, elapsed := range []time.Duration{37 * time.Millisecond, 37*time.Millisecond + time.Nanosecond} {
		activity := &agentWorkActivity{}
		wait := &HarnessWaitRecord{Id: 1, On: "test host", Cause: HarnessWaitHost, DurationMs: elapsed.Milliseconds()}
		activity.openParallelWait(wait)
		activity.closeParallelWait(wait, elapsed, settings.longWaitThreshold())
		got := activity.resultWaits()
		if elapsed == settings.LongWaitThreshold {
			if len(got) != 0 {
				t.Fatal("wait at the threshold appeared in the result")
			}
			continue
		}
		if len(got) != 1 || got[0].DurationMs != 37 {
			t.Fatalf("wait after the threshold %+v", got)
		}
		got = append(got, HarnessWaitRecord{Id: 2, On: "short wait", DurationMs: 36})
		event := newHarnessEventOf(HarnessEventAgentEnd, "longWaits", got)
		var out bytes.Buffer
		NewHarnessTerminalRenderer(&HarnessTerminalRendererArgs{Out: &out, Settings: settings}).Render(t.Context(), event)
		if !strings.Contains(out.String(), "Waited 37 ms on test host") || strings.Contains(out.String(), "short wait") {
			t.Fatalf("custom wait threshold %q", out.String())
		}
	}
	settings.LongWaitThreshold = 0
	if settings.longWaitThreshold() != 2*time.Minute {
		t.Fatal("older settings lost the default wait threshold")
	}
}
