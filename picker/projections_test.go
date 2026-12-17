package picker

import (
	"fmt"
	"strings"
	"testing"
)

// Complete, synthetic public facts. No fixture, checker, prompt or production key is used.
func pickerTestRelease() (Release, *Results) {
	price := Price{NanoUsd: Classes{Fresh: 100, Output: 100}}
	workerPrice := Price{NanoUsd: Classes{Fresh: 5, Output: 5}}
	setup := Setup{Provider: "test", Serving: "s1", Quantization: "fixture", Effort: "high", Strength: "strong"}
	counts := Counts{Worker: Usage{Tokens: Classes{Fresh: 1000}, ActiveMs: 700}, Useful: Useful{Tokens: Classes{Fresh: 1000}, Calls: 1, ActiveMs: 700}, ElapsedMs: 1000, Passed: true}
	estimate := Estimate{SuccessPpm: 900000, Counts: counts}
	release := Release{Version: "fixture", Analysis: "v3.1", Baseline: "baseline", BaselineName: "Opus 5.5", BaselineSetup: setup,
		PriceDate: "2026-12-17", PriceSource: "fixture", Rates: ReferenceRates(price.NanoUsd, 100000000),
		Models: []Model{{Id: "baseline", Provider: "test", Route: "direct", Serving: "s1", Price: price}, {Id: "worker", Provider: "test", Route: "tee", Serving: "s1", Price: workerPrice}}}
	result := &Results{Bench: "test1"}
	for _, task := range Tasks() {
		for i := range TaskCount {
			result.Commitments = append(result.Commitments, Commitment{Task: task, Id: fmt.Sprintf("%s-%d", task, i), Digest: fmt.Sprintf("%064x", i+len(result.Commitments))})
		}
		for _, model := range release.Models {
			release.Projections = append(release.Projections, Projection{Task: task, Combination: model.Id, Source: "fixture", Low: estimate, Central: estimate, High: estimate})
		}
	}
	for _, model := range release.Models {
		cell := Measurement{Combination: model.Id, Task: Files, Bench: "test1", Date: "2026-12-17", Worker: setup}
		for round := range RoundCount {
			for i := range TaskCount {
				cell.Trials = append(cell.Trials, Trial{TaskId: fmt.Sprintf("files-%d", i), Round: int64(round + 1), BudgetNanoUsd: 1_000_000_000, Counts: counts})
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
	lookup := func(results *Results, task Task) Tag {
		table, err := NewTable(release, results)
		if err != nil {
			t.Fatal(err)
		}
		return table.Lookup(task, "worker")
	}
	partial := *results
	partial.Cells = partial.Cells[1:]
	if got := lookup(&partial, Files); got.Display != "20× · projected" || !got.Projected {
		t.Fatalf("mixed projection %+v", got)
	}
	for i := range results.Cells[1].Trials {
		results.Cells[1].Trials[i].Counts.Useful.Tokens.Fresh = 40
	}
	if got := lookup(results, Files); got.Display != "0.80×" || got.Projected || got.Measured == "" {
		t.Fatalf("lower measurement %+v", got)
	}
	if !lookup(results, Chat).Projected {
		t.Fatal("changed an unrelated type")
	}
	release.Models[1].Serving = "s2"
	if got := lookup(results, Files); !got.Stale || got.Display != "0.80×" {
		t.Fatalf("stale measurement %+v", got)
	}
	release.Models[1].Price.NanoUsd.Fresh = 10
	if got := lookup(results, Files); got.Display != "0.40×" {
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
			trial.Counts.Useful = Useful{}
		}
		table, err := NewTable(release, results)
		if err != nil {
			t.Fatal(err)
		}
		row := table.Lookup(Files, "worker")
		if row.Recommended != (count == 12) || (row.Display != "") != (count == 12) || row.Disabled != (count == 0) ||
			!row.Visible(true, false) || !row.Visible(false, true) || row.Visible(false, false) != (count > 0) {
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
	models := []Model{{Id: "small", Open: true, Route: "local"}, {Id: "medium", Open: true, Route: "tee"}, {Id: "large", Route: "plan", Family: "openai"}, {Id: "managed", Route: "session"}}
	rates := map[string]float64{"small": 0.1, "medium": 0.5, "large": 0.8, "managed": 1}
	if len(Candidates(Chat, models, rates)) != 3 {
		t.Fatal("chat contains pairs or attached models")
	}
	choices := Candidates(Files, models, rates)
	if len(choices) != 9 {
		t.Fatalf("unexpected candidates %+v", choices)
	}
	for _, pair := range choices {
		parsed, ok := ParseCombination(pair.Id())
		if !ok || parsed != pair {
			t.Fatalf("ambiguous %q", pair.Id())
		}
	}
	for _, id := range []string{"", "a+review:a", "a+other:b", "a+review:b+review:c"} {
		if _, ok := ParseCombination(id); ok {
			t.Fatalf("accepted ambiguous %q", id)
		}
	}
}

// The public results must bind all 56 commitments and every trial to its expected set.
func TestPickerTrialIntegrity(t *testing.T) {
	release, results := pickerTestRelease()
	results.Cells[1].Trials[1] = results.Cells[1].Trials[0]
	if _, err := NewTable(release, results); err == nil {
		t.Fatal("accepted a repeated trial")
	}
	_, results = pickerTestRelease()
	results.Commitments[0].Digest = "oops"
	if _, err := NewTable(release, results); err == nil {
		t.Fatal("accepted a missing commitment")
	}
}

// The same fixed price, success and time boundaries apply to every
// surface. A plan's list price never implies a per-task bill.
func TestPickerRecommendationDetail(t *testing.T) {
	tag := Tag{
		Worker:    Metrics{Behavioral: 2, Success: 0.85, NanoUsdPerPass: 2, MinutesPerPass: 1.5},
		Reference: Metrics{Behavioral: 1, Success: 0.9, NanoUsdPerPass: 4, MinutesPerPass: 1},
	}
	line := detail(tag, Model{Route: "local"}, Model{Id: "large", Route: "plan", Provider: "chatgpt"})
	for _, want := range []string{"Mostly price", "1/2", "worker local and free", "finishes fewer, 85% against 90%", "twice as long", "On your ChatGPT plan, no charge per task within its limits."} {
		if !strings.Contains(line, want) {
			t.Fatalf("missing %q in %q", want, line)
		}
	}
	tag.Worker.Success = 0.86
	tag.Worker.MinutesPerPass = 0.5
	line = detail(tag, Model{Route: "local"}, Model{})
	if !strings.HasPrefix(line, "Free: no charge, electricity only") || !strings.Contains(line, "similar success") || !strings.Contains(line, "half the time") {
		t.Fatalf("local detail %q", line)
	}
}
