// Synthetic commitments and recorded calls exercise the release limits and retry rules.
package harnessbench

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Build a public-shaped set without copying any of the bench's fixtures.
func syntheticTagTasks(t *testing.T) ([]TagFixture, []sidecar.PickerCommitment) {
	t.Helper()
	held := make([]TagFixture, 20)
	tasks := sidecar.PickerTasks()[1:]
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
	run := func(ctx context.Context, task TagFixture, measurement sidecar.PickerMeasurement, round int64, limit int64) (TagTrial, error) {
		calls++
		if task.Task == sidecar.PickerChat && limit != 1_000_000_000 {
			t.Fatal("wrong task floor")
		}
		usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 100, Output: 10}, ActiveMs: 500}
		return TagTrial{Id: RunId{byte(calls)}, Checker: CheckerPass, Record: RecordClean, ChargeNanoUsd: 200,
			CallRecord: RecordedRun{ElapsedMs: 1000, Kept: []string{"answer"}, Calls: []RecordedCall{{Id: "answer", Usage: usage}}}}, nil
	}
	cell := sidecar.PickerMeasurement{Task: sidecar.PickerChat, Combination: "worker", Bench: "fixture", Date: "2026-12-17",
		Worker: sidecar.PickerSetup{Provider: "fixture", Serving: "v1", Strength: "strong", Quantization: "test", Effort: "high"}}
	invalid := cell
	invalid.Combination = "worker+mentor:other"
	if err := bench.Measure(t.Context(), invalid, fixtures, nil, run); err == nil || calls != 0 || bench.SpentNanoUsd != 0 {
		t.Fatal("charged a provider for a pair without a mentor setup")
	}
	if err := bench.Measure(t.Context(), cell, fixtures, nil, run); err != nil {
		t.Fatal(err)
	}
	if calls != 24 || bench.SpentNanoUsd != 4800 || len(bench.Results.Cells) != 1 {
		t.Fatalf("incomplete cell %d cost %d", calls, bench.SpentNanoUsd)
	}
	// The changed input is last in its cell. No earlier task may incur a charge.
	last := len(fixtures) - 1
	for last >= 0 && fixtures[last].Task == sidecar.PickerChat {
		last--
	}
	cell.Task = fixtures[last].Task
	fixtures[last].Key = []byte("changed")
	if err := bench.Measure(t.Context(), cell, fixtures, nil, run); err == nil || calls != 24 || bench.SpentNanoUsd != 4800 {
		t.Fatal("charged a provider before checking the entire committed input")
	}
	fixtures[last].Key = []byte("key")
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

// The caller and the runner may reuse their records after every request.
func TestPickerTagMeasurementOwnsSetup(t *testing.T) {
	fixtures, published := syntheticTagTasks(t)
	bench, err := NewTagBench("fixture", published)
	if err != nil {
		t.Fatal(err)
	}
	setup := sidecar.PickerSetup{Provider: "fixture", Serving: "v1", Strength: "strong", Quantization: "test", Effort: "high"}
	cell := sidecar.PickerMeasurement{Task: sidecar.PickerFiles, Combination: "worker+mentor:other", Bench: "fixture", Date: "2026-12-17",
		Worker: setup, Mentor: &setup, Trials: make([]sidecar.PickerTrial, 0, 24)}
	calls := 0
	run := func(ctx context.Context, task TagFixture, measurement sidecar.PickerMeasurement, round int64, limit int64) (TagTrial, error) {
		calls++
		if measurement.Mentor.Serving != "v1" {
			t.Fatal("an earlier runner changed the next setup")
		}
		measurement.Mentor.Serving = "changed"
		usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 100, Output: 10}, ActiveMs: 500}
		return TagTrial{Id: RunId{byte(calls)}, Checker: CheckerPass, Record: RecordClean, ChargeNanoUsd: 200,
			CallRecord: RecordedRun{ElapsedMs: 1000, Kept: []string{"answer"}, Calls: []RecordedCall{{Id: "answer", Usage: usage}}}}, nil
	}
	if err := bench.Measure(t.Context(), cell, fixtures, nil, run); err != nil {
		t.Fatal(err)
	}
	setup.Serving = "other"
	cell.Trials = append(cell.Trials, sidecar.PickerTrial{})
	if bench.Results.Cells[0].Mentor.Serving != "v1" || bench.Results.Validate() != nil {
		t.Fatal("retained caller-owned observations")
	}
}
