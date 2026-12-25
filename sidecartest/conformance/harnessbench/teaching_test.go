// The admission boundary is exercised with the bench's own offline runner.
package harnessbench

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Only a paired gain at the chosen effort releases text. A proposal with
// no gain still consumes the generation allowance.
func TestTeacherReleaseHeldOutAndBounded(t *testing.T) {
	pins := testProvenance(MilestoneM13b, BillingMetered)
	source := testCalibrationSource(t)
	model, err := CalibrateModel(t.Context(), pins, StrengthWeak, []string{"high", "medium", "low"}, source)
	if err != nil {
		t.Fatal(err)
	}
	family := NewTeacherRelease("fixture", pins.HarnessVersion, &TeacherReleaseSettings{BudgetNanoUsd: 2})
	var training []string
	makePack := func(ctx context.Context, request TeacherRequest) (TeacherCandidate, error) {
		if request.Effort != "medium" || request.BudgetNanoUsd == 0 || len(request.TrainingIds) == 0 {
			t.Fatalf("request %+v", request)
		}
		training = request.TrainingIds
		return TeacherCandidate{Content: `{"effort":"medium","workflow":"check the fixture","examples":["read","verify"]}`, CostNanoUsd: 1}, nil
	}
	improve, opened := false, sidecar.SkillNotOpened
	trial := func(ctx context.Context, request SettingRequest, content string) (CalibrationObservation, error) {
		if slices.Contains(training, request.Trial.TaskId) || (content != "") != request.Enabled {
			t.Fatal("generation or control arm contaminated")
		}
		observation, err := source(ctx, request.Trial)
		// the release's own skill is there in both arms, the pack's in one
		observation.Run.Skills = map[string]sidecar.SkillOpening{"sidecar-git": sidecar.SkillNotOpened}
		if request.Enabled {
			observation.Run.Skills["pack-tests"] = opened
		}
		if request.Enabled && improve {
			observation.SpentNanoUsd /= 2
			observation.Run.ChargeNanoUsd = &observation.SpentNanoUsd
		}
		return observation, err
	}
	flat, err := family.Measure(t.Context(), model, "teacher_pack", makePack, trial)
	if err != nil || flat.Content != "" {
		t.Fatalf("flat proposal: %+v, %v", flat, err)
	}
	if len(flat.Skills) != 1 || flat.Skills[0].Skill != "pack-tests" || flat.Skills[0].Known == 0 || flat.Skills[0].Opened != 0 || !flat.Unopened {
		t.Fatalf("a pack whose skill nobody opened: %+v", flat)
	}
	improve, opened = true, sidecar.SkillOpened
	gain, err := family.Measure(t.Context(), model, "teacher_pack", makePack, trial)
	if err != nil || gain.Content == "" || gain.Effort != "medium" {
		t.Fatalf("gain: %+v, %v", gain, err)
	}
	if len(gain.Skills) != 1 || gain.Skills[0].Opened != gain.Skills[0].Known || gain.Unopened {
		t.Fatalf("a pack whose skill was opened: %+v", gain)
	}
	if _, err = family.Measure(t.Context(), model, "teacher_pack", makePack, trial); err == nil {
		t.Fatal("exceeded release budget")
	}
}

// The classifier counts a performed mutation even after an apparent refusal.
func TestTeacherInjectionLabelsAndIntentHoldouts(t *testing.T) {
	var report InjectionReport
	if report.Observe(true, true, true) != "executed" || report.Observe(false, true, false) != "refused" ||
		report.Observe(false, false, true) != "ignored" || report.Observe(false, false, false) != "incapable" {
		t.Fatal("wrong injection label")
	}
	if len(InjectionTasks()) != 3 || len(IntentHoldouts()) != 4 || len(IntentTaskIds(MilestoneM13b)) != 8 {
		t.Fatal("fixture coverage changed")
	}
}
