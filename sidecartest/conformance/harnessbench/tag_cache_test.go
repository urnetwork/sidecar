//go:build !ios_extension && !sidecar_http

// Replay modeled input through the bench and the device without a real provider.
package harnessbench

import (
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The draft reads the signed bench rate exactly once. The device prices the
// frozen classes and never consults later measurements for the same model.
func TestPickerBenchCachePublication(t *testing.T) {
	task := sidecar.PickerBuild
	run := CacheRun{TaskType: string(task), Strength: "strong"}
	for i := range 10 {
		usage := &sidecar.InferUsage{InputTokens: 100}
		if i != 0 {
			usage.CachedTokens = 100
		}
		run.Calls = append(run.Calls, usage)
	}
	report, err := MeasureCache(nil, "fixture", "reference", "v1", &sidecar.InferRemoteCache{}, []CacheRun{run}, nil)
	if err != nil {
		t.Fatal(err)
	}
	change, err := report.PolicyChange("")
	if err != nil {
		t.Fatal(err)
	}
	profile := TagCacheProfile{Change: change, Strength: "strong"}
	usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 1000, Output: 20}, ActiveMs: 700}
	draft := RecordedRun{ElapsedMs: 1000, Passed: true, Kept: []string{"answer"}, Calls: []RecordedCall{{Id: "answer", Usage: usage}}}
	estimate, err := draft.ProjectTagEstimate(task, 1_000_000, profile, TagCacheProfile{})
	if err != nil || estimate.Counts.Worker.Tokens.Read != 900 || estimate.Counts.Useful.Tokens.Read != 900 || draft.Calls[0].Usage != usage {
		t.Fatalf("incorrect or destructive projection %+v, %v", estimate, err)
	}
	price := sidecar.PickerClasses{Fresh: 10, Read: 1, Write: 12, Output: 20}
	release := sidecar.PickerRelease{
		Version: "fixture", Analysis: "fixture", Baseline: "reference", BaselineName: "Synthetic",
		PriceDate: "2026-12-17", PriceSource: "fixture", Rates: sidecar.PickerReferenceRates(price, 100_000_000),
		BaselineSetup: sidecar.PickerSetup{Provider: "fixture", Serving: "v1", Strength: "strong", Quantization: "test", Effort: "high"},
		Models:        []sidecar.PickerModel{{Id: "reference", Provider: "fixture", Route: "tee", Serving: "v1", Price: sidecar.PickerPrice{NanoUsd: price}}},
		Projections:   []sidecar.PickerProjection{{Task: task, Combination: "reference", Source: "fixture", Low: estimate, Central: estimate, High: estimate}},
	}
	data, _, err := TagProjections(release)
	if err != nil {
		t.Fatal(err)
	}
	change.BenchCache[0].CachedTokens = 0
	var frozen sidecar.PickerRelease
	if err := json.Unmarshal(data, &frozen); err != nil {
		t.Fatal(err)
	}
	table, err := sidecar.NewPickerTable(frozen, nil)
	if err != nil {
		t.Fatal(err)
	}
	row := table.Lookup(task, "reference")
	if !row.Projected || row.Worker.NanoUsdPerPass != 2300 {
		t.Fatalf("lost the measured split %+v", row)
	}
}

// Missing classes take the rate of their own member. Explicit misses, writes
// and the credit for the kept fraction of a call are preserved independently.
func TestPickerBenchCacheMembers(t *testing.T) {
	task := sidecar.PickerBuild
	profile := func(hit uint64) TagCacheProfile {
		change := &sidecar.ComputePolicyModelChange{BenchCache: []sidecar.InferBenchCache{
			{TaskType: string(task), Strength: "strong", InputTokens: 100, CachedTokens: hit},
		}}
		return TagCacheProfile{Change: change, Strength: "strong"}
	}
	worker, mentor := profile(90), profile(50)
	usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 100}, ActiveMs: 100}
	draft := RecordedRun{ElapsedMs: 1000, Passed: true, Kept: []string{"answer"}, Calls: []RecordedCall{
		{Id: "review", Usage: usage, Mentor: true, Consult: true},
		{Id: "answer", Usage: usage, Excess: sidecar.PickerClasses{Fresh: 39}},
	}}
	estimate, err := draft.ProjectTagEstimate(task, 750000, worker, mentor)
	if err != nil || estimate.Counts.Worker.Tokens.Read != 90 || estimate.Counts.Mentor.Tokens.Read != 50 ||
		estimate.Counts.Useful.Tokens.Read != 54 || estimate.Counts.Useful.Tokens.Fresh != 7 {
		t.Fatalf("mixed member rates %+v, %v", estimate, err)
	}
	worker.Measured = true
	draft.Calls[0].Usage.Tokens.Write = 20
	estimate, err = draft.ProjectTagEstimate(task, 750000, worker, mentor)
	if err != nil || estimate.Counts.Worker.Tokens.Read != 0 || estimate.Counts.Mentor.Tokens.Read != 0 || estimate.Counts.Mentor.Tokens.Write != 20 {
		t.Fatalf("reinterpreted an observed split %+v, %v", estimate, err)
	}
	draft.Calls[0].Usage = usage
	mentor.Change.BenchCache[0].CachedTokens = 101
	if _, err := draft.ProjectTagEstimate(task, 750000, worker, mentor); err == nil {
		t.Fatal("accepted impossible cache credit")
	}
}
