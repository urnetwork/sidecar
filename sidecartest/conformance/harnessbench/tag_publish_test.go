// Exercise replacement and replay across two synthetic benchmark releases.
package harnessbench

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A failed refresh retains the last complete cell, while a completed
// replacement on the next benchmark is immediately public, even if worse.
func TestPickerTagPublication(t *testing.T) {
	fixtures, published := syntheticTagTasks(t)
	first, err := NewTagBench("v1", published)
	if err != nil {
		t.Fatal(err)
	}
	setup := sidecar.PickerSetup{Provider: "fixture", Serving: "v1", Strength: "strong", Quantization: "test", Effort: "high"}
	price := sidecar.PickerPrice{NanoUsd: sidecar.PickerClasses{Fresh: 100, Output: 100}}
	release := sidecar.PickerRelease{
		Version: "N", Analysis: "v3.1", Baseline: "reference", BaselineName: "Opus 5.5", BaselineSetup: setup,
		PriceDate: "2026-12-01", PriceSource: "fixture", Rates: sidecar.PickerReferenceRates(price.NanoUsd, 100_000_000),
		Models: []sidecar.PickerModel{
			{Id: "reference", Provider: "fixture", Serving: "v1", Route: "direct", Price: price},
			{Id: "worker", Provider: "fixture", Serving: "v1", Route: "tee", Price: price},
		},
	}
	calls := 0
	run := func(ctx context.Context, task TagFixture, cell sidecar.PickerMeasurement, round int64, limit int64) (TagTrial, error) {
		calls++
		usage := sidecar.PickerUsage{Tokens: sidecar.PickerClasses{Fresh: 100, Output: 10}, ActiveMs: 500}
		outcome := CheckerPass
		if cell.Bench == "v2" {
			outcome = CheckerFail
		}
		return TagTrial{Id: RunId{byte(calls)}, Checker: outcome, Record: RecordClean, ChargeNanoUsd: 200,
			CallRecord: RecordedRun{ElapsedMs: 1000, Kept: []string{"answer"}, Calls: []RecordedCall{{Id: "answer", Usage: usage}}}}, nil
	}
	cell := sidecar.PickerMeasurement{Task: sidecar.PickerChat, Bench: "v1", Date: "2026-12-01", Worker: setup}
	for _, id := range []string{"reference", "worker"} {
		cell.Combination = id
		if err := first.Measure(t.Context(), cell, fixtures, nil, run); err != nil {
			t.Fatal(err)
		}
	}
	changed := slices.Clone(published)
	changed[0].Digest = fmt.Sprintf("%064x", 1)
	if _, err := ResumeTagBench("v1", changed, first.Results); err == nil {
		t.Fatal("changed the prior task set")
	}
	next, err := ResumeTagBench("v2", published, first.Results)
	if err != nil {
		t.Fatal(err)
	}
	cell.Bench, cell.Date = "v2", "2026-12-10"
	failed := func(context.Context, TagFixture, sidecar.PickerMeasurement, int64, int64) (TagTrial, error) {
		return TagTrial{}, errors.New("temporary failure")
	}
	if err := next.Measure(t.Context(), cell, fixtures, nil, failed); err == nil || next.Results.Cells[1].Bench != "v1" {
		t.Fatal("lost the previous cell on a failed run")
	}
	if err := next.Measure(t.Context(), cell, fixtures, nil, run); err != nil {
		t.Fatal(err)
	}
	if len(next.Results.Cells) != 2 || next.Results.Cells[1].Bench != "v2" || !next.Results.Retains(first.Results) || first.Results.Cells[1].Bench != "v1" {
		t.Fatal("changed history or lost a result")
	}
	future, err := ResumeTagBench("v3", published, next.Results)
	if err != nil || !future.Results.Retains(next.Results) {
		t.Fatalf("lost a historical task set: %v", err)
	}
	future.Results.Previous[0].Commitments[0].Digest = fmt.Sprintf("%064x", 1)
	if future.Results.Retains(next.Results) || next.Results.Previous[0].Commitments[0].Digest != published[0].Digest {
		t.Fatal("mutated an earlier release or accepted changed historical evidence")
	}
	artifact, err := next.Publication(release)
	if err != nil {
		t.Fatal(err)
	}
	if artifact.ProjectionsSha256 != fmt.Sprintf("%x", sha256.Sum256(artifact.Projections)) || bytes.Contains(artifact.Results, fixtures[0].Fixture) {
		t.Fatal("unbound projection or leaked fixture")
	}
	var results sidecar.PickerResults
	var prices sidecar.PickerRelease
	if json.Unmarshal(artifact.Results, &results) != nil || json.Unmarshal(artifact.Projections, &prices) != nil {
		t.Fatal("missing public inputs")
	}
	report, err := prices.Report(&results, next.SpentNanoUsd)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := json.Marshal(report)
	if err != nil || !bytes.Equal(observed, artifact.Report) || !report.Rows[1].Current.Disabled {
		t.Fatal("unreproducible or suppressed result")
	}
}
