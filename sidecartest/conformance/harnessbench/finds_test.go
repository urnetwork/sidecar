// Synthetic places and windows only. The runner that makes them is the e2e case FILE-10.
package harnessbench

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Twenty finds by description and twenty by name, with the wanted file first, fourth or missing as places says.
func testFindTrials(pins Provenance, strength Strength, described, named []int) []FindTrial {
	trials := []FindTrial{}
	for index := range 20 {
		trials = append(trials,
			FindTrial{Provenance: pins, Strength: strength, TaskId: fmt.Sprintf("described-%d", index), Task: FindDescription, Place: described[index%len(described)], Linked: true},
			FindTrial{Provenance: pins, Strength: strength, TaskId: fmt.Sprintf("named-%d", index), Task: FindTasks()[1+index%4], Place: named[index%len(named)]})
	}
	return trials
}

// Both groups are held to both targets, and a report says each model's share that history served.
func TestFindBenchReportsByModel(t *testing.T) {
	pins, settings := testProvenance(MilestoneM11, BillingLocal), DefaultFindSettings()
	report, err := MeasureFinds(pins, StrengthWeak, testFindTrials(pins, StrengthWeak, []int{1, 1, 1, 1, 4}, []int{1}), settings)
	if err != nil {
		t.Fatal(err)
	}
	if report.Described != (FindShare{Finds: 20, First: 16, Top: 20}) || report.Named != (FindShare{Finds: 20, First: 20, Top: 20}) || report.Tasks[FindIgnored].Finds != 5 ||
		report.Linked != 20 || report.LinkedFirst != 16 || report.LinkedPercent() != 50 || len(report.Misses(settings)) != 0 {
		t.Fatalf("%+v misses %v", report, report.Misses(settings))
	}
	// one find below either share, in either group alone
	late := testFindTrials(pins, StrengthWeak, []int{1, 1, 1, 1, 4}, []int{1})
	late[0].Place = 2
	gone := testFindTrials(pins, StrengthWeak, []int{1}, []int{1})
	gone[1].Place, gone[3].Place = 6, 0
	for name, trials := range map[string][]FindTrial{"by description 15 of 20 first": late, "by name 18 of 20 first and 18 in the first 5": gone} {
		report, err := MeasureFinds(pins, StrengthWeak, trials, settings)
		if err != nil {
			t.Fatal(err)
		}
		if missed := report.Misses(settings); len(missed) != 1 || !strings.HasPrefix(missed[0], name) {
			t.Errorf("%s: misses %q", name, missed)
		}
	}
}

// Half a fixture, another model's row or a task run twice makes no report.
func TestFindBenchRefusesMixedOrIncompleteTrials(t *testing.T) {
	pins, settings := testProvenance(MilestoneM11, BillingLocal), DefaultFindSettings()
	for name, change := range map[string]func([]FindTrial) []FindTrial{
		"another model":    func(rows []FindTrial) []FindTrial { rows[0].Provenance.Model = "different"; return rows },
		"another strength": func(rows []FindTrial) []FindTrial { rows[0].Strength = StrengthWeak; return rows },
		"twice":            func(rows []FindTrial) []FindTrial { return append(rows, rows[0]) },
		"unknown task":     func(rows []FindTrial) []FindTrial { rows[0].Task = "guess"; return rows },
		"no names":         func(rows []FindTrial) []FindTrial { return rows[:1] },
		"a place below 1":  func(rows []FindTrial) []FindTrial { rows[0].Place = -1; return rows },
	} {
		if report, err := MeasureFinds(pins, StrengthStrong, change(testFindTrials(pins, StrengthStrong, []int{1}, []int{1})), settings); err == nil {
			t.Errorf("%s: %+v", name, report)
		}
	}
}

// One window in a hundred may be long, two may not, and one lost edit stops the release.
func TestFindReleaseReport(t *testing.T) {
	settings, orders := DefaultFindSettings(), []string{"save first", "write first"}
	windows := func(long int) []time.Duration {
		out := []time.Duration{}
		for index := range 100 {
			if index < long {
				out = append(out, time.Minute)
			} else {
				out = append(out, time.Second)
			}
		}
		return out
	}
	crossings := []FindCrossing{{Order: orders[0], Edits: 2}, {Order: orders[0], SameLine: true, Edits: 2}, {Order: orders[1], Edits: 2}, {Order: orders[1], SameLine: true, Edits: 3}}
	report, err := MeasureFindRelease(map[FindChange][]time.Duration{FindOutside: windows(1), FindPushed: windows(0)}, orders, crossings, settings)
	if err != nil || report.Stale[FindOutside] != time.Second || report.Edits != 9 || len(report.Misses(settings)) != 0 {
		t.Fatalf("%+v, %v", report, err)
	}
	crossings[3].Lost = 1
	report, err = MeasureFindRelease(map[FindChange][]time.Duration{FindOutside: windows(2), FindPushed: windows(0)}, orders, crossings, settings)
	if err != nil || len(report.Misses(settings)) != 2 {
		t.Fatalf("%+v, %v misses %v", report, err, report.Misses(settings))
	}
	for name, refused := range map[string]func() (*FindReleaseReport, error){
		"too few windows": func() (*FindReleaseReport, error) {
			return MeasureFindRelease(map[FindChange][]time.Duration{FindOutside: windows(0), FindPushed: windows(0)[:99]}, orders, crossings, settings)
		},
		"an order left out": func() (*FindReleaseReport, error) {
			return MeasureFindRelease(map[FindChange][]time.Duration{FindOutside: windows(0), FindPushed: windows(0)}, orders, crossings[:3], settings)
		},
	} {
		if report, err := refused(); err == nil {
			t.Errorf("%s: %+v", name, report)
		}
	}
}
