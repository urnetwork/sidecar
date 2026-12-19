package harnessbench

import (
	"fmt"
	"testing"
)

// HIMP-1, HIMP-2. Both variants fix failures on held-out tasks. One spends more to do so, even
// though its proposer calls it a success. The other improves goodput without increasing spend.
func TestImprovementAdmissionRequiresHeldOutGoodput(t *testing.T) {
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), testProvenance(MilestoneM13b, BillingMetered), StrengthStrong, []string{"medium"}, source)
	if err != nil {
		t.Fatal(err)
	}
	surface := testImprovementSurface()
	change, err := surface.ChangeHash([]ImprovementEdit{{File: "read.txt", Text: "Read one file."}})
	if err != nil {
		t.Fatal(err)
	}
	var tasks []ImprovementReserve
	var pairs []ImprovementPair
	for i := range 20 {
		id := fmt.Sprintf("reserve-%d", i)
		tasks = append(tasks, ImprovementReserve{TaskId: id, Tier: string(taskSizeSmall), Profile: ProfileLocal})
		request := CalibrationRequest{Provenance: model.pins, TaskId: id, Strength: StrengthStrong, Effort: "medium", Limit: model.settings.runLimit(taskSizeSmall, BillingMetered)}
		for round := 1; round <= 3; round++ {
			base, err := source(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := source(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			if round == 1 && i < 6 {
				base.Run.Checker = CheckerFail
				base.UsefulNanoUsd = 0
				base.UsefulTime = 0
			}
			pairs = append(pairs, ImprovementPair{Round: round, Change: change, Base: base, Candidate: candidate})
		}
	}
	accepted, err := model.CompareImprovement(t.Context(), change, tasks, pairs, nil)
	if err != nil || !accepted.Decision.Enabled || !accepted.WithinNoise || accepted.Parallel != nil || accepted.NoParallelReason == "" || len(accepted.BaseGoodput) != 3 {
		t.Fatalf("beneficial change %+v %v", accepted, err)
	}
	reference := &ParallelReference{Provenance: model.pins, Attempts: 2, MeanSpendNanoUsd: 560_000_000, Goodput: 0.25}
	for i := range pairs {
		candidate := &pairs[i].Candidate
		candidate.SpentNanoUsd = candidate.SpentNanoUsd * 14 / 10
		*candidate.Run.ChargeNanoUsd = candidate.SpentNanoUsd
	}
	declined, err := model.CompareImprovement(t.Context(), change, tasks, pairs, reference)
	if err != nil || declined.Decision.Enabled || declined.Decision.On.Success <= declined.Decision.Off.Success || declined.Parallel == nil || declined.Parallel.Attempts != 2 {
		t.Fatalf("costly change %+v %v", declined, err)
	}
	pairs[0] = pairs[1]
	if _, err := model.CompareImprovement(t.Context(), change, tasks, pairs, reference); err == nil {
		t.Fatal("accepted a duplicate pair")
	}
	if _, err := surface.ChangeHash([]ImprovementEdit{{File: "hook.py", Text: "unused"}}); err == nil {
		t.Fatal("unchanged candidate has an admission identity")
	}
}
