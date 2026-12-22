//go:build !ios_extension && !sidecar_http

// Check cache measurements, release criteria and prompt history on synthetic runs.
package harnessbench

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Each Messages write counts as input. A shared prefix shorter than the
// minimum after a compaction costs one cold call in the ideal run.
func TestCacheBenchMeasuresCeilingAndHoldsTheRelease(t *testing.T) {
	cache := &sidecar.InferRemoteCache{MinPrefixTokens: 512, StepTokens: 128}
	run := CacheRun{TaskType: "code", Strength: "strong"}
	for i := range 10 {
		messages := &sidecar.InferMessagesUsage{InputTokens: 100, CacheCreationInputTokens: 100, CacheReadInputTokens: 800}
		if i == 0 || i == 5 {
			messages.InputTokens += 800
			messages.CacheReadInputTokens = 0
		}
		usage := messages.Counts()
		switch i {
		case 5:
			usage.CacheMiss = &sidecar.InferCacheMiss{Kind: sidecar.InferCacheMissPlannedBreak, Break: sidecar.InferCacheBreakCompaction, SharedTokens: 300}
		case 7:
			usage.CacheMiss = &sidecar.InferCacheMiss{Kind: sidecar.InferCacheMissUnplannedChange}
		}
		run.Calls = append(run.Calls, usage)
	}
	short := CacheRun{TaskType: "research", Strength: "weak", Calls: run.Calls[:9]}
	previous := []sidecar.InferBenchCache{{TaskType: "code", Strength: "strong", InputTokens: 100, CachedTokens: 69}}
	report, err := MeasureCache(nil, "test", "model", "pin", cache, []CacheRun{short, run}, previous)
	if err != nil || len(report.Rows) != 1 {
		t.Fatalf("bench report %+v %v", report, err)
	}
	row := report.Rows[0]
	if row.HitRate != .64 || row.Ceiling != float64(8*896)/10000 || !row.BelowFloor || !row.BelowGoal || !row.Drop ||
		row.CrossedFloor || row.Misses["unplanned_change"] != 1 || row.Misses["compaction"] != 1 {
		t.Fatalf("cache gate %+v", row)
	}
	if _, err := report.PolicyChange(""); err == nil || !strings.Contains(err.Error(), "unplanned_change") {
		t.Fatalf("missing release hold or explanation %v", err)
	}
	// a label that says where the byte moved names the part in the alarm
	run.Calls[7].CacheMiss = &sidecar.InferCacheMiss{Kind: sidecar.InferCacheMissUnplannedChange, Part: sidecar.InferCachePartTools}
	named, err := MeasureCache(nil, "test", "model", "pin", cache, []CacheRun{run}, previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := named.PolicyChange(""); err == nil || !strings.Contains(err.Error(), "unplanned_change in tools:1") {
		t.Fatalf("a held release that does not name the tools: %v", err)
	}
	change, err := report.PolicyChange("The tool order changed in this build.")
	if err != nil || len(change.BenchCache) != 1 || change.BenchCache[0].InputTokens != 10000 || change.BenchCache[0].CachedTokens != 6400 || change.BenchCache[0].CeilingTokens != 8*896 {
		t.Fatalf("policy change %+v %v", change, err)
	}
}

// A small drop across the floor also holds a release. A large run
// contributes proportionally more than a small run.
func TestCacheBenchCrossesFloorWithWeightedInput(t *testing.T) {
	runs := []CacheRun{}
	for _, count := range []uint64{100, 900} {
		run := CacheRun{TaskType: "research", Strength: "weak"}
		for range 10 {
			run.Calls = append(run.Calls, &sidecar.InferUsage{InputTokens: count})
		}
		runs = append(runs, run)
	}
	for _, call := range runs[0].Calls {
		call.CachedTokens = 0
	}
	for _, call := range runs[1].Calls {
		call.CachedTokens = 790
	}
	previous := []sidecar.InferBenchCache{{TaskType: "research", Strength: "weak", InputTokens: 100, CachedTokens: 81}}
	report, err := MeasureCache(nil, "test", "model", "pin", &sidecar.InferRemoteCache{}, runs, previous)
	if err != nil {
		t.Fatal(err)
	}
	if row := report.Rows[0]; row.Drop || !row.CrossedFloor || row.HitRate != .79 {
		t.Fatalf("two-point fall through the floor %+v", row)
	}
	if _, err := report.PolicyChange(" "); err == nil {
		t.Fatal("held release was signed without a note")
	}
}

// Probe the actual provider cache across a person's reply, then simulate a
// template that rewrites the system head before rendering the next turn.
func TestCacheBenchProbesATemplateAcrossAReply(t *testing.T) {
	settings := computetest.DefaultFakePrefixCacheSettings(computetest.FakePrefixCacheChatCompletions)
	clock := sidecartest.NewFakeClock(time.Unix(1767225600, 0))
	provider, err := computetest.NewFakePrefixCache(settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	cache := &sidecar.InferRemoteCache{MinPrefixTokens: settings.MinimumTokenCount, StepTokens: settings.StepTokenCount}
	probe := func(rewrite bool) error {
		provider.EvictAll()
		return ProbeReplyCache(t.Context(), cache, func(ctx context.Context, reply bool) (*sidecar.InferUsage, error) {
			head := strings.Repeat("head ", 1100)
			if reply && rewrite {
				head = "changed " + head
			}
			messages := []map[string]string{{"role": "system", "content": head}, {"role": "user", "content": "first question"}}
			if reply {
				messages = append(messages, map[string]string{"role": "assistant", "content": "reply?"}, map[string]string{"role": "user", "content": "yes"})
			}
			body, err := json.Marshal(map[string]any{"messages": messages})
			if err != nil {
				return nil, err
			}
			hit, err := provider.Observe(computetest.FakePrefixCacheKey{Account: "test"}, body)
			if err != nil {
				return nil, err
			}
			return &sidecar.InferUsage{InputTokens: uint64(hit.InputTokenCount), CachedTokens: uint64(hit.ReadTokenCount)}, nil
		})
	}
	if err := probe(false); err != nil {
		t.Fatalf("stable template %v", err)
	}
	if err := probe(true); err == nil {
		t.Fatal("a template rewrite was missed")
	}
}

// A projection with no recorded split uses this task's exact numerator
// and denominator. No measured classes or signed document are changed.
func TestCacheBenchProjectionPreservesHistory(t *testing.T) {
	rate := sidecar.InferBenchCache{TaskType: "build", Strength: "strong", InputTokens: 100, CachedTokens: 93}
	change := &sidecar.ComputePolicyModelChange{BenchCache: []sidecar.InferBenchCache{rate}}
	for _, input := range []CacheInput{
		{Fresh: 100, Measured: true}, {Fresh: 25, Read: 5}, {Fresh: 25, Write: 12},
	} {
		if projected, err := ProjectCacheInput(change, "build", "strong", input); err != nil || projected != input {
			t.Fatalf("changed observed split %+v to %+v: %v", input, projected, err)
		}
	}
	input := CacheInput{Fresh: 101}
	projected, err := ProjectCacheInput(change, "build", "strong", input)
	if err != nil || projected.Read != 93 || projected.Fresh != 8 || change.BenchCache[0] != rate {
		t.Fatalf("projection %+v: %v", projected, err)
	}
	if other, err := ProjectCacheInput(change, "build", "weak", input); err != nil || other != input {
		t.Fatalf("another strength took the rate: %+v %v", other, err)
	}
	largest := CacheInput{Fresh: math.MaxInt64}
	change.BenchCache[0].InputTokens = math.MaxUint64
	change.BenchCache[0].CachedTokens = math.MaxUint64
	if all, err := ProjectCacheInput(change, "build", "strong", largest); err != nil || all.Read != largest.Fresh || all.Fresh != 0 {
		t.Fatalf("full hit rate overflowed: %+v %v", all, err)
	}
	change.BenchCache = append(change.BenchCache, rate)
	if _, err := ProjectCacheInput(change, "build", "strong", input); err == nil {
		t.Fatal("accepted multiple rates for one task and strength")
	}
}
