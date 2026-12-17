package harnessbench

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/picker"
)

// Build a public-shaped set without copying any of the private fixtures.
func syntheticTagTasks(t *testing.T) ([]TagFixture, []picker.Commitment) {
	t.Helper()
	held := make([]TagFixture, 20)
	tasks := picker.Tasks()[1:]
	for i := range held {
		held[i] = TagFixture{Id: fmt.Sprintf("holdout-%d", i), Task: tasks[i%len(tasks)], Size: "M"}
	}
	extra, err := TagAdditions(held)
	if err != nil || len(extra) != 36 {
		t.Fatalf("additional tasks %d: %v", len(extra), err)
	}
	for _, group := range [][]TagFixture{held, extra} {
		for i := range group {
			group[i].Fixture = []byte("fixture " + group[i].Id)
			group[i].Key = []byte("key")
			group[i].Checker = []byte("checker")
		}
	}
	commitments, err := TagCommitments(held, extra)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(held, extra), commitments
}

// A changed fixture stops just its cell, an incomplete set never publishes, and
// the operator's cap rejects a new trial before a provider is called.
func TestPickerTagCommitments(t *testing.T) {
	fixtures, published := syntheticTagTasks(t)
	bench, err := NewTagBench("fixture", published)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	run := func(ctx context.Context, task TagFixture, measurement picker.Measurement, round int64, limit int64) (TagTrial, error) {
		calls++
		if task.Task == picker.Chat && limit != 1_000_000_000 {
			t.Fatal("wrong task floor")
		}
		usage := picker.Usage{Tokens: picker.Classes{Fresh: 100, Output: 10}, ActiveMs: 500}
		return TagTrial{Id: RunId{byte(calls)}, Checker: CheckerPass, Record: RecordClean, ChargeNanoUsd: 200,
			CallRecord: RecordedRun{ElapsedMs: 1000, Kept: []string{"answer"}, Calls: []RecordedCall{{Id: "answer", Usage: usage}}}}, nil
	}
	cell := picker.Measurement{Task: picker.Chat, Combination: "worker", Bench: "fixture", Date: "2026-12-17",
		Worker: picker.Setup{Provider: "fixture", Serving: "v1", Strength: "strong", Quantization: "test", Effort: "high"}}
	if err := bench.Measure(t.Context(), cell, fixtures, nil, run); err != nil {
		t.Fatal(err)
	}
	if calls != 24 || bench.SpentNanoUsd != 4800 || len(bench.Results.Cells) != 1 {
		t.Fatalf("incomplete cell %d cost %d", calls, bench.SpentNanoUsd)
	}
	cell.Task = fixtures[0].Task
	fixtures[0].Key = []byte("other key")
	if err := bench.Measure(t.Context(), cell, fixtures, nil, run); err == nil || calls != 24 {
		t.Fatal("ran after digest change")
	}
	fixtures[0].Key = []byte("key")
	bench.LimitNanoUsd = bench.SpentNanoUsd
	if err := bench.Measure(t.Context(), cell, fixtures, nil, run); err == nil || calls != 24 {
		t.Fatal("ran over cap")
	}
	if len(bench.Results.Cells) != 1 {
		t.Fatal("published a partial result")
	}
}
