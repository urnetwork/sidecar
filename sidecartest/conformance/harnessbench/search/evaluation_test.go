//go:build !js && !ios_extension && !sidecar_http

package search

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// The same twenty reserved tasks and authority serve the regular search and the offline comparison.
func testEvaluation(t *testing.T, pass *Pass, cheaper bool) (Evaluation, *int) {
	t.Helper()
	pass.Prices.CapNanoUsd = 1_000_000_000_000
	pass.Prices.RunNanoUsd = 5_000_000_000
	eval := Evaluation{Provenance: harnessbench.Provenance{Serving: harnessbench.ServingPin{Provider: "synthetic"}, HarnessVersion: "r1", Model: "provider-model-off", ModelVersion: "r1", FixtureVersion: "f1", Milestone: harnessbench.MilestoneM13b, Billing: harnessbench.BillingMetered}}
	var names []string
	for i := range 20 {
		name := fmt.Sprintf("unseen-%02d", i)
		names = append(names, name)
		eval.Reserve = append(eval.Reserve, harnessbench.ImprovementReserve{TaskId: name, Tier: "S", Profile: harnessbench.ProfileLocal})
	}
	var err error
	pass.Tripwire, err = harnessbench.NewEvidenceTripwire([]harnessbench.EvidenceChecker{{HiddenPaths: []string{"private/answer.go"}, VerdictLines: []string{"quoted verdict"}}}, names)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := harnessbench.StageTasks(harnessbench.StageArgs{Milestone: eval.Provenance.Milestone, Billing: eval.Provenance.Billing, EnclaveProfile: true})
	if err != nil {
		t.Fatal(err)
	}
	var id uint64
	record := func(ctx context.Context, r harnessbench.CalibrationRequest) (harnessbench.CalibrationObservation, error) {
		id++
		var run harnessbench.RunId
		binary.BigEndian.PutUint64(run[8:], id)
		profile := harnessbench.ProfileLocal
		if staged, ok := stage.Task(r.TaskId); ok {
			profile = staged.Profile
		}
		amount, turns, wall := uint64(400_000_000), 1, time.Minute
		return harnessbench.CalibrationObservation{Request: r, Run: harnessbench.TaskRun{
			TaskId: r.TaskId, RunId: run, Profile: profile, BashEnabled: profile == harnessbench.ProfileEnclave, Checker: harnessbench.CheckerPass,
			Record: harnessbench.RecordClean, AppliedLimit: r.Limit, ChargeNanoUsd: &amount, Turns: &turns, Elapsed: &wall,
		}, SpentNanoUsd: amount, UsefulNanoUsd: 100_000_000, UsefulTime: 30 * time.Second}, nil
	}
	eval.Calibration, err = harnessbench.CalibrateModel(t.Context(), eval.Provenance, harnessbench.StrengthStrong, []string{"medium"}, record)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	eval.Check = func(ctx context.Context, signed SignedTrial) (harnessbench.CalibrationObservation, error) {
		calls++
		trial := signed.Trial
		want := "Read one file."
		if trial.Candidate {
			want = "Read carefully."
		}
		if !signed.Verify(ctx, pass.Authority) || trial.Manifest["prompt.txt"] != want {
			t.Fatal("incorrect signed manifest")
		}
		observed, err := record(ctx, trial.Request)
		if cheaper && trial.Candidate {
			observed.SpentNanoUsd /= 2
			*observed.Run.ChargeNanoUsd = observed.SpentNanoUsd
		} else if trial.Candidate {
			// The probe helped but the extra spend on held-out tasks hurts goodput.
			observed.SpentNanoUsd *= 2
			*observed.Run.ChargeNanoUsd = observed.SpentNanoUsd
		}
		signed.Trial.Request.TaskId = "changed"
		if signed.Verify(ctx, pass.Authority) {
			t.Fatal("changed trial retained its signature")
		}
		return observed, err
	}
	return eval, &calls
}

// HIMP-1. The release measurement consumes only the adopted, attributed change, with every run
// signed independently. Its checkers, not the successful probe, make the release decision.
func TestSearchMeasuresTheComposedManifest(t *testing.T) {
	pass, executor := newTestPass(t, []Proposal{testProposal("Read carefully."), {}, testProposal("Read carefully.")})
	eval, calls := testEvaluation(t, pass, false)
	report, err := pass.Evaluate(t.Context(), []Fixture{testFixture("HB-6")}, eval)
	if err != nil || *calls != 120 || report.Measurement == nil || report.Measurement.Admission == nil || report.Measurement.Admission.Decision.Enabled || len(report.Change.Edits) != 1 {
		t.Fatalf("measurement after %d trials: %v", *calls, err)
	}
	for _, session := range executor.sessions {
		if strings.Contains(session.Evidence, "unseen-") {
			t.Fatal("revealed a held-out id to the proposer")
		}
	}
}
