//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// HSTR-3. A signed bench limit is recorded in the same call as the result. Every ls call gets a
// different call id and usage total. Only the first call returns anything new.
func TestHarnessProgressMeterStopsOnlyAtTheShownLimit(t *testing.T) {
	for _, test := range []struct {
		strength HarnessStrength
		cap      int
		measured int
		limit    int
		turn     string
	}{
		{strength: HarnessStrengthStrong, limit: 10, turn: "turn 1 of 100"},
		{strength: HarnessStrengthWeak, measured: 34, limit: 34, turn: "turn 1 of 1,000"},
		{strength: HarnessStrengthWeak, measured: 2, limit: 30, cap: 40, turn: "turn 1 of 40"},
	} {
		world, _, worst, _ := newHarnessRunBudgetWeakWorld(t)
		world.harness.settings.MaxTurnCount = 100
		world.harness.settings.WeakMaxTurnCount = 1000
		const pin = `"provider_model_id": "test/model-35b"`
		fields := fmt.Sprintf(`, "harness":%q,"measured":true`, test.strength)
		if test.measured > 0 {
			fields += fmt.Sprintf(`, "harness_settings":{"measured_on":"2026-12-14","no_progress_turns":%d,"cost_stop_nano_usd":1}`, test.measured)
		}
		policy, err := testAttestVerifyDocument(t, testAttestPolicyEdit(t, pin, pin+fields))
		if err != nil {
			t.Fatal(err)
		}
		world.check.policy.setPolicy(policy, nil)
		agent := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, 1000*worst, test.cap)
		log := harnessCollect(t, agent)
		harnessPromptIdle(t, agent, "List the files.")
		events := log.until(t, HarnessEventAgentSettled)
		if got := harnessStopReason(events[len(events)-1]); got != HarnessStopNoProgress {
			t.Fatalf("%s stop %s", test.strength, got)
		}
		var meters []*HarnessTurnMeter
		for _, event := range events {
			if meter := event.TurnMeter(); meter != nil {
				meters = append(meters, meter)
			}
		}
		if len(meters) != test.limit+1 || !strings.Contains(meters[0].Text(), test.turn) || strings.Contains(meters[0].Text(), "no progress") {
			t.Fatalf("%s had %d meters, wanted one new result and %d repeats", test.strength, len(meters), test.limit)
		}
		for turns := 1; turns <= test.limit; turns++ {
			line := meters[turns].Text()
			if !strings.Contains(line, fmt.Sprintf("no progress %d of %d", turns, test.limit)) || strings.Contains(line, "cost stop") ||
				harnessQuoteMeterLines(line) != "> "+line {
				t.Fatalf("%s meter %s", test.strength, line)
			}
		}
	}
}

// HSTR-3. The stop remains optional and cannot compete with a smaller device budget. When the
// model spends the last available dollar at the provider, no next request goes out unattended.
func TestHarnessProgressCostStop(t *testing.T) {
	world, _, worst, charge := newHarnessRunBudgetWeakWorld(t)
	world.harness.settings.MaxTurnCount = 100
	const pin = `"provider_model_id": "test/model-35b"`
	fields := fmt.Sprintf(`, "harness":"strong","measured":true,"harness_settings":{"measured_on":"2026-12-14","cost_stop_nano_usd":%d}`, 3*charge)
	policy, err := testAttestVerifyDocument(t, testAttestPolicyEdit(t, pin, pin+fields))
	if err != nil {
		t.Fatal(err)
	}
	world.check.policy.setPolicy(policy, nil)
	agent := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, 1000*worst, 0)
	log := harnessCollect(t, agent)
	stop, msg, calls := harnessRunBudgetWeakTestRun(t, world, agent, "List the files.")
	if stop != HarnessStopCost || calls != 3 || !strings.Contains(msg, "cost stop") {
		t.Fatalf("stopped %s with %s after %d calls", stop, msg, calls)
	}
	count := 0
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		if meter := event.TurnMeter(); meter != nil {
			count++
			if meter.BudgetLeft == nil || meter.BudgetLeft.Period != "cost stop" || meter.BudgetLeft.NanoUsd != uint64(3-count)*charge {
				t.Fatalf("budget before stop: %s", meter.Text())
			}
		}
	}
	if count != 3 {
		t.Fatalf("%d meters", count)
	}
}

// The change can be the first tool in the batch. Repeated text in a later result never hides it.
func TestHarnessProgressCountsTheBatch(t *testing.T) {
	progress := harnessProgress{}
	read := &harnessCallResult{toolCall: &HarnessPiToolCall{Name: "read"}, text: "old"}
	history := DefaultHarnessSettings().ProgressHistoryCount
	for turn := 0; turn < 5; turn++ {
		progress.observe(read, history)
		progress.settle()
	}
	if progress.stalled != 4 {
		t.Fatal("lost repeated results")
	}
	progress.observe(&harnessCallResult{toolCall: &HarnessPiToolCall{Name: "write", Arguments: []byte(`{"path":"a","content":"new"}`)}, text: "3 bytes written"}, history)
	progress.observe(read, history)
	progress.settle()
	if progress.stalled != 0 {
		t.Fatal("a file change did not reset the counter")
	}
}

// HSTR-3. The question a person is asked at either limit names that limit, and offers to go on, another model or a local
// one. Left unanswered, the run ends with the same reason.
func TestHarnessProgressQuestionNamesTheLimit(t *testing.T) {
	for reason, words := range map[string]string{HarnessStopNoProgress: "turns without progress", HarnessStopCost: "measured cost stop"} {
		world, _, worst, charge := newHarnessRunBudgetWeakWorld(t)
		world.harness.settings.MaxTurnCount = 100
		const pin = `"provider_model_id": "test/model-35b"`
		fields := `, "harness":"strong","measured":true`
		if reason == HarnessStopCost {
			fields += fmt.Sprintf(`, "harness_settings":{"measured_on":"2026-12-14","cost_stop_nano_usd":%d}`, 3*charge)
		}
		policy, err := testAttestVerifyDocument(t, testAttestPolicyEdit(t, pin, pin+fields))
		if err != nil {
			t.Fatal(err)
		}
		world.check.policy.setPolicy(policy, nil)
		agent := harnessRunBudgetWeakTestAgent(t, world, harnessStrengthTestWeakModel, 1000*worst, 0)
		defer world.harness.UiBroker().AttachPerson(agent.Run().Id())()
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "List the files.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventUiRequest)
		request := events[len(events)-1].UiRequest()
		if request.Title != harnessStrengthTestWeakModel+" failed: "+reason || !strings.Contains(request.Message, words) ||
			!slices.Contains(request.Options, HarnessFailureRetry) || !slices.Contains(request.Options, HarnessFailureAnotherModel) ||
			!slices.Contains(request.Options, HarnessFailureLocal) {
			t.Fatalf("the question at %s: %+v", reason, request)
		}
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Cancelled: true}); err != nil {
			t.Fatal(err)
		}
		events = log.until(t, HarnessEventAgentSettled)
		if stop := harnessStopReason(events[len(events)-1]); stop != reason {
			t.Fatalf("the run stopped for %s, want %s", stop, reason)
		}
	}
}
