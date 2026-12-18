// The synthetic runner varies the four delayed mechanisms jointly first.
package harnessbench

import (
	"context"
	"testing"
	"time"
)

// Isolate only after a measured loss. Distinguish weak intent failures from
// a mechanism that costs nothing, and compare critical paths, not fan-out.
func TestParallelPairedSettings(t *testing.T) {
	for _, strength := range []Strength{StrengthStrong, StrengthWeak} {
		source := testCalibrationSource(t)
		pins := testProvenance(MilestoneM11, BillingMetered)
		model, err := CalibrateModel(t.Context(), pins, strength, []string{"medium"}, source)
		if err != nil {
			t.Fatal(err)
		}
		isolated := map[string]bool{}
		trial := func(ctx context.Context, request ParallelRequest) (CalibrationObservation, ParallelTrace, error) {
			obs, err := source(ctx, request.Trial)
			trace := ParallelTrace{Steps: []ParallelStep{{Duration: 10 * time.Second}, {Duration: 20 * time.Second, Needs: []int{0}}},
				Work: 90 * time.Second, Tools: 30 * time.Second, Waits: map[string]time.Duration{"person": 10 * time.Second}}
			if request.SingleCall {
				isolated[request.Setting] = true
			}
			if request.Enabled && request.Setting == "delayed_results" {
				trace.Steps[1].Needs = nil
				trace.Steps[1].Child = true
				if strength == StrengthWeak {
					trace.AnswerChangedWork = true
					trace.PollCompletion = 45 * time.Second
				}
			}
			if strength == StrengthWeak && request.Enabled && (request.Setting == "delayed_results" || request.Setting == "park_calls") {
				obs.UsefulNanoUsd, obs.UsefulTime = 0, 0
				obs.Run.Checker = CheckerFail
			}
			if request.Setting == "step_reviews" && request.Enabled && strength == StrengthStrong {
				obs.SpentNanoUsd /= 2
				obs.Run.ChargeNanoUsd = &obs.SpentNanoUsd
			}
			return obs, trace, err
		}
		report, err := model.MeasureParallel(t.Context(), trial)
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Tasks) < 2 || report.Pass3["false"].Total == 0 || report.Pass3["false"].Total != report.Pass3["false"].Passed {
			t.Fatalf("coverage %+v", report)
		}
		task := report.Tasks[1]
		if task.Wall != time.Minute || task.CriticalPath != 20*time.Second || task.ToolShare != 0.5 || task.Parallel != 1.5 ||
			task.ChildrenHelped == nil || !*task.ChildrenHelped || task.Waits["person"] != 10*time.Second {
			t.Fatalf("parallel figures %+v", task)
		}
		if !report.Enabled["jobs"] || !report.Enabled["push_child_answers"] || !report.Enabled["batch_reminders"] {
			t.Fatalf("unaffected switches %+v", report.Enabled)
		}
		if strength == StrengthWeak {
			if len(isolated) != 4 || report.Enabled["park_calls"] || report.Enabled["ask_and_continue"] || report.Enabled["step_reviews"] || report.Foreground != 45*time.Second {
				t.Fatalf("weak settings %+v, isolated %+v", report.Enabled, isolated)
			}
		} else if len(isolated) != 0 || !report.Enabled["park_calls"] || !report.Enabled["ask_and_continue"] || !report.Enabled["step_reviews"] || report.Foreground != 30*time.Second {
			t.Fatalf("strong settings %+v, isolated %+v", report.Enabled, isolated)
		}
	}
}

// The loss margin is strict. Counterfeit timelines cannot hide a cycle or
// a longer path than the task's own elapsed time.
func TestParallelStrictMarginAndTrace(t *testing.T) {
	settings := defaultScoreSettings()
	decision := &SettingDecision{Off: SettingReport{Runs: 100, Passed: 100}, On: SettingReport{Runs: 100, Passed: 97}}
	if settings.costsParallelPoints(decision) {
		t.Fatal("three points is within the margin")
	}
	decision.On.Passed--
	if !settings.costsParallelPoints(decision) {
		t.Fatal("more than three points accepted")
	}
	for _, trace := range []ParallelTrace{
		{Steps: []ParallelStep{{Needs: []int{0}}}},
		{Steps: []ParallelStep{{Duration: time.Minute + 1}}},
		{Steps: []ParallelStep{{}}, Waits: map[string]time.Duration{"secret": 1}},
		{Steps: []ParallelStep{{}}, Tools: 1},
	} {
		if _, _, err := trace.criticalPath(time.Minute); err == nil {
			t.Fatalf("accepted %+v", trace)
		}
	}
}
