//go:build !ios_extension

// Synthetic prices and observations exercise the same gates as signed inputs.
package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

// Complete, synthetic public facts. No fixture, checker, prompt or production key is used.
func pickerTestRelease() (PickerRelease, *PickerResults) {
	price := PickerPrice{NanoUsd: PickerClasses{Fresh: 100, Output: 100}}
	workerPrice := PickerPrice{NanoUsd: PickerClasses{Fresh: 5, Output: 5}}
	setup := PickerSetup{Provider: "test", Serving: "s1", Quantization: "fixture", Effort: "high", Strength: "strong"}
	counts := PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: 1000}, ActiveMs: 700}, Useful: PickerUseful{Tokens: PickerClasses{Fresh: 1000}, Calls: 1, ActiveMs: 700}, ElapsedMs: 1000, Passed: true}
	estimate := PickerEstimate{SuccessPpm: 900000, Counts: counts}
	release := PickerRelease{Version: "fixture", Analysis: "v3.1", Baseline: "baseline", BaselineName: "Opus 5.5", BaselineSetup: setup,
		PriceDate: "2026-12-17", PriceSource: "fixture", Rates: PickerReferenceRates(price.NanoUsd, 100000000),
		Models: []PickerModel{{Id: "baseline", Provider: "test", Route: "direct", Serving: "s1", Price: price}, {Id: "worker", Provider: "test", Route: "tee", Serving: "s1", Price: workerPrice}}}
	result := &PickerResults{Bench: "test1"}
	for _, task := range PickerTasks() {
		for i := range DefaultPickerSettings().TaskCount {
			result.Commitments = append(result.Commitments, PickerCommitment{Task: task, Id: fmt.Sprintf("%s-%d", task, i), Digest: fmt.Sprintf("%064x", 1+len(result.Commitments))})
		}
		for _, model := range release.Models {
			release.Projections = append(release.Projections, PickerProjection{Task: task, Combination: model.Id, Source: "fixture", Low: estimate, Central: estimate, High: estimate})
		}
	}
	for _, model := range release.Models {
		cell := PickerMeasurement{Combination: model.Id, Task: PickerFiles, Bench: "test1", Date: "2026-12-17", Worker: setup}
		for round := range DefaultPickerSettings().RoundCount {
			for i := range DefaultPickerSettings().TaskCount {
				cell.Trials = append(cell.Trials, PickerTrial{TaskId: fmt.Sprintf("files-%d", i), Round: int64(round + 1), BudgetNanoUsd: 1_000_000_000, Counts: counts})
			}
		}
		result.Cells = append(result.Cells, cell)
	}
	return release, result
}

// The baseline and the worker must both be measured on this type before a projection goes away.
// A later release reweights a lower measurement and does not restore the projection.
func TestPickerMeasuredReplacement(t *testing.T) {
	release, results := pickerTestRelease()
	lookup := func(results *PickerResults, task PickerTask) PickerTag {
		table, err := NewPickerTable(release, results)
		if err != nil {
			t.Fatal(err)
		}
		return table.Lookup(task, "worker")
	}
	partial := *results
	partial.Cells = partial.Cells[1:]
	if got := lookup(&partial, PickerFiles); got.Display != "20× · projected" || !got.Projected {
		t.Fatalf("mixed projection %+v", got)
	}
	for i := range results.Cells[1].Trials {
		results.Cells[1].Trials[i].Counts.Useful.Tokens.Fresh = 40
	}
	if got := lookup(results, PickerFiles); got.Display != "0.80×" || got.Projected || got.Measured == "" {
		t.Fatalf("lower measurement %+v", got)
	}
	if !lookup(results, PickerChat).Projected {
		t.Fatal("changed an unrelated type")
	}
	release.Models[1].Serving = "s2"
	if got := lookup(results, PickerFiles); !got.Stale || got.Display != "0.80×" {
		t.Fatalf("stale measurement %+v", got)
	}
	release.Models[1].Price.NanoUsd.Fresh = 10
	if got := lookup(results, PickerFiles); got.Display != "0.40×" {
		t.Fatalf("release weights %+v", got)
	}
	if partial.Retains(*results) {
		t.Fatal("accepted results dropping a baseline")
	}
}

// Half the baseline is inclusive. Zero success is disabled even on the local default.
func TestPickerGate(t *testing.T) {
	release, results := pickerTestRelease()
	for _, count := range []int{12, 11, 0} {
		for i := count; i < len(results.Cells[1].Trials); i++ {
			trial := &results.Cells[1].Trials[i]
			trial.Counts.Passed = false
			trial.Counts.Useful = PickerUseful{}
		}
		table, err := NewPickerTable(release, results)
		if err != nil {
			t.Fatal(err)
		}
		row := table.Lookup(PickerFiles, "worker")
		if row.Recommended != (count == 12) || (row.Display != "") != (count == 12) || row.Disabled != (count == 0) ||
			!row.visible(true, false) || !row.visible(false, true) || row.visible(false, false) != (count > 0) {
			t.Fatalf("gate at %d: %+v", count, row)
		}
		if count == 11 && (!strings.HasPrefix(row.Status, "Not recommended") || row.Ratio == 0) {
			t.Fatalf("lost measured detail %+v", row)
		}
		if count == 12 && !strings.Contains(row.Detail, "Mostly price") {
			t.Fatalf("missing detail %q", row.Detail)
		}
	}
}

// Chat stays single-model. Only eligible stronger models can review a worker or take over.
func TestPickerCandidates(t *testing.T) {
	models := []PickerModel{{Id: "small", Open: true, Route: "local"}, {Id: "medium", Open: true, Route: "tee"}, {Id: "large", Route: "plan", Family: "openai"}, {Id: "managed", Route: "session"}}
	rates := map[string]float64{"small": 0.1, "medium": 0.5, "large": 0.8, "managed": 1}
	if len(PickerCandidates(PickerChat, models, rates)) != 3 {
		t.Fatal("chat contains pairs or attached models")
	}
	choices := PickerCandidates(PickerFiles, models, rates)
	if len(choices) != 9 {
		t.Fatalf("unexpected candidates %+v", choices)
	}
	for _, pair := range choices {
		parsed, ok := ParsePickerCombination(pair.Id())
		if !ok || parsed != pair {
			t.Fatalf("ambiguous %q", pair.Id())
		}
	}
	for _, id := range []string{"", "a+review:b", "a+reviewer:b", "a+mentor:b+review:c", "a+mentor:a", "a+other:b", "a+mentor:b+mentor:c"} {
		if _, ok := ParsePickerCombination(id); ok {
			t.Fatalf("accepted ambiguous %q", id)
		}
	}
}

// The public results must bind all 56 commitments and every trial to its expected set.
func TestPickerTrialIntegrity(t *testing.T) {
	release, results := pickerTestRelease()
	results.Cells[1].Trials[1] = results.Cells[1].Trials[0]
	if _, err := NewPickerTable(release, results); err == nil {
		t.Fatal("accepted a repeated trial")
	}
	_, results = pickerTestRelease()
	results.Commitments[0].Digest = results.Commitments[1].Digest
	if _, err := NewPickerTable(release, results); err == nil {
		t.Fatal("accepted the same fixture under two ids")
	}
	results.Commitments[0].Digest = "oops"
	if _, err := NewPickerTable(release, results); err == nil {
		t.Fatal("accepted a missing commitment")
	}
}

// The same fixed price, success and time boundaries apply to every
// surface. A plan's list price never implies a per-task bill.
func TestPickerRecommendationDetail(t *testing.T) {
	tag := PickerTag{
		Worker:    PickerMetrics{Behavioral: 2, Success: 0.85, NanoUsdPerPass: 2, MinutesPerPass: 1.5},
		Reference: PickerMetrics{Behavioral: 1, Success: 0.9, NanoUsdPerPass: 4, MinutesPerPass: 1},
	}
	line := pickerDetail(tag, PickerModel{Route: "local"}, PickerModel{Id: "large", Route: "plan", Provider: "chatgpt"})
	for _, want := range []string{"Mostly price", "1/2", "worker local and free", "finishes fewer, 85% against 90%", "twice as long", "On your ChatGPT plan, no charge per task within its limits."} {
		if !strings.Contains(line, want) {
			t.Fatalf("missing %q in %q", want, line)
		}
	}
	tag.Worker.Success = 0.86
	tag.Worker.MinutesPerPass = 0.5
	line = pickerDetail(tag, PickerModel{Route: "local"}, PickerModel{})
	if !strings.HasPrefix(line, "Free: no charge, electricity only") || !strings.Contains(line, "similar success") || !strings.Contains(line, "half the time") {
		t.Fatalf("local detail %q", line)
	}
}

// Replaying a signed historical cell cannot add a mentor or route to the
// device's current catalog. A permitted pair keeps its measured result.
func TestPickerHistoricalPair(t *testing.T) {
	release, results := pickerTestRelease()
	previous := results.Cells[1]
	previous.Combination = "worker+fallback:other"
	mentor := previous.Worker
	previous.Mentor = &mentor
	results.Cells = append(results.Cells, previous)
	check := func(want bool) {
		t.Helper()
		table, err := NewPickerTable(release, results)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, pair := range table.combinations(previous.Task) {
			if pair.Id() == previous.Combination {
				found = true
			}
		}
		tag := table.Lookup(previous.Task, previous.Combination)
		if found != want || (tag.Measured != "") != want || tag.Recommended != want {
			t.Fatalf("pair visible %v, want %v, tag %+v", found, want, tag)
		}
	}
	check(false)
	other := release.Models[1]
	other.Id = "other"
	other.Route = "direct"
	release.Models = append(release.Models, other)
	check(false)
	release.Models[2].Route = "tee"
	check(true)
}
