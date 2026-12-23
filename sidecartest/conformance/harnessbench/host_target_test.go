package harnessbench

import (
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Ten runs at target, each with its first pass after minutes and the host as busy as busy says. late of them miss it.
func testHostTargetRuns(target float64, minutes float64, busy int, late int) []HostTargetRun {
	runs := []HostTargetRun{}
	for i := range 10 {
		first := time.Duration(minutes * float64(time.Minute))
		task := DeadlineTask{Trial: DeadlineTrial{Trial: CalibrationRequest{TaskId: fmt.Sprintf("task-%d", i)}, Round: 1, Frame: DeadlineTiers},
			OnTime: late <= i, FirstPass: &first, HostBusyPercent: busy}
		runs = append(runs, HostTargetRun{Target: target, Task: task})
	}
	return runs
}

// D-DUE-21. The bench takes the lowest target that costs the first pass nothing, and never one that no run came near or
// that made first passes late.
func TestMeasureHostTarget(t *testing.T) {
	for name, test := range map[string]struct {
		runs [][]HostTargetRun
		want float64
	}{
		"a lower target is slower":          {[][]HostTargetRun{testHostTargetRuns(.60, 20, 60, 0), testHostTargetRuns(.95, 10, 95, 0)}, .95},
		"a lower target is about as fast":   {[][]HostTargetRun{testHostTargetRuns(.95, 10, 95, 0), testHostTargetRuns(.80, 10.4, 80, 0), testHostTargetRuns(.50, 20, 50, 0)}, .80},
		"a full host is slower":             {[][]HostTargetRun{testHostTargetRuns(1, 14, 100, 0), testHostTargetRuns(.85, 10, 84, 0)}, .85},
		"a faster target delivers less":     {[][]HostTargetRun{testHostTargetRuns(.95, 8, 95, 2), testHostTargetRuns(.80, 10, 80, 0)}, .80},
		"every first pass is late":          {[][]HostTargetRun{testHostTargetRuns(.80, 20, 80, 10), testHostTargetRuns(.90, 10, 90, 10), testHostTargetRuns(.95, 10, 95, 10)}, .90},
		"no run came near the lower target": {[][]HostTargetRun{testHostTargetRuns(.70, 10, 40, 0), testHostTargetRuns(.95, 10, 95, 0)}, .95},
		"no run came near either":           {[][]HostTargetRun{testHostTargetRuns(.70, 10, 40, 0), testHostTargetRuns(.95, 10, 40, 0)}, 0},
		"one target alone":                  {[][]HostTargetRun{testHostTargetRuns(.95, 10, 95, 0)}, 0},
		"other runs at each":                {[][]HostTargetRun{testHostTargetRuns(.95, 10, 95, 0), testHostTargetRuns(.80, 10, 80, 0)[:9]}, 0},
		"a run counted twice":               {[][]HostTargetRun{testHostTargetRuns(.95, 10, 95, 0), testHostTargetRuns(.80, 10, 80, 0), testHostTargetRuns(.80, 10, 80, 0)[:1]}, 0},
	} {
		runs := []HostTargetRun{}
		for _, some := range test.runs {
			runs = append(runs, some...)
		}
		report, err := MeasureHostTarget(nil, sidecar.HarnessHostEnclave, runs)
		if test.want == 0 {
			if err == nil {
				t.Errorf("%s: took %v", name, report.Target)
			}
			continue
		}
		if err != nil || report.Target != test.want || len(report.Scores) != len(test.runs) {
			t.Errorf("%s: %+v, %v, want %v", name, report, err, test.want)
		}
	}
	if _, err := MeasureHostTarget(nil, "watch", append(testHostTargetRuns(.95, 10, 95, 0), testHostTargetRuns(.80, 10, 80, 0)...)); err == nil {
		t.Error("measured a class of host the scheduler does not know")
	}
}

// A run that delivered nothing at one target is left out of the times at every target.
func TestMeasureHostTargetComparesTheSameRuns(t *testing.T) {
	slow, fast := testHostTargetRuns(.80, 10, 80, 1), testHostTargetRuns(.95, 10, 95, 1)
	slow[0].Task.FirstPass = nil
	hours := 5 * time.Hour
	fast[0].Task.FirstPass = &hours
	report, err := MeasureHostTarget(nil, sidecar.HarnessHostDesktop, append(slow, fast...))
	if err != nil || report.Target != .80 || report.Scores[0].FirstPass != 10*time.Minute || report.Scores[1].FirstPass != 10*time.Minute {
		t.Fatalf("%+v, %v", report, err)
	}
	if report.Scores[1].MeanBusyPercent != 95 || report.Scores[1].OnTime != 9 {
		t.Fatalf("the score of the fuller host: %+v", report.Scores[1])
	}
}

// The release's settings take the target for its class alone, and the defaults hold none.
func TestHostTargetReportApply(t *testing.T) {
	settings := sidecar.DefaultHarnessSettings().Hosts
	if len(settings.ClassCpuTargets) != 0 {
		t.Fatalf("a target nobody measured: %v", settings.ClassCpuTargets)
	}
	before := settings.CpuTarget
	for class, target := range map[sidecar.HarnessHostClass]float64{sidecar.HarnessHostEnclave: 1, sidecar.HarnessHostDesktop: .85} {
		if err := (&HostTargetReport{Class: class, Target: target}).Apply(&settings); err != nil {
			t.Fatal(err)
		}
	}
	if settings.CpuTarget != before || len(settings.ClassCpuTargets) != 2 || settings.ClassCpuTargets[sidecar.HarnessHostEnclave] != 1 || settings.ClassCpuTargets[sidecar.HarnessHostDesktop] != .85 {
		t.Fatalf("the release's settings: %+v", settings)
	}
	if err := (&HostTargetReport{Class: sidecar.HarnessHostPhone}).Apply(&settings); err == nil {
		t.Fatal("applied no target")
	}
}
