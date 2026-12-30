//go:build sidecar_testhooks

// A row's rules as single runs, on the cases that hold evs instances at barriers in sidecar's own code or kill them there:
// FS-2 waits at one and FS-75 is registered on this build alone.

package fault

import (
	"slices"
	"testing"
)

// A case's runs made one at a time, each record written as JSON and read back as another process would, in any order the
// runs allow: the same runs CheckRow makes, reported the same but for their times.
func TestRowRunsAreCheckRowsRuns(t *testing.T) {
	for _, name := range []struct{ row, testCase string }{{"FS-2", ""}, {"FS-116", ""}, {"FS-124", "cli"}} {
		registration := Lookup(name.row, name.testCase, TierT2)
		if registration == nil {
			t.Fatalf("%v is not registered on T2", name)
		}
		settings := DefaultRuleSettings()
		settings.Seeds = seedRange(3)
		settings.Processes = nil
		whole := CheckRow(t.Context(), registration, settings)
		report := makeRowRuns(t, registration, settings, nil)
		if whole.Failed() || report.Failed() {
			t.Fatalf("%v failed:\n%s\n%s", name, whole, report)
		}
		for _, both := range []*RowReport{whole, report} {
			both.Costs = RuleCosts{Fixed: RuleCost{Runs: both.Costs.Fixed.Runs}, Twin: RuleCost{Runs: both.Costs.Twin.Runs}, Explore: RuleCost{Runs: both.Costs.Explore.Runs}, ExploreTwin: RuleCost{Runs: both.Costs.ExploreTwin.Runs}, EveryWrite: RuleCost{Runs: both.Costs.EveryWrite.Runs}, Replays: RuleCost{Runs: both.Costs.Replays.Runs}}
		}
		if whole.String() != report.String() {
			t.Errorf("%v:\n%s\nand by its runs\n%s", name, whole, report)
		}
	}
}

// Every write of a row on the unknown list is one run, named for it, and repeated by that name.
func TestRowRunsLoseEachWriteOnce(t *testing.T) {
	registration := Lookup("FS-75", "", TierT2)
	settings := DefaultRuleSettings()
	settings.Seeds = seedRange(1)
	runs, err := NewRowRuns(registration, settings)
	if err != nil {
		t.Fatal(err)
	}
	record, err := runs.Run(t.Context(), &RowRun{Name: FixedRunName}, settings.Net)
	if err != nil || record.Failed() {
		t.Fatalf("the fixed run: %v %s", err, record.Failure())
	}
	runs.Record(record)
	listed, more := runs.Runs()
	if more {
		t.Error("one seed leaves nothing to show")
	}
	lost := []LostWrite{}
	for _, run := range listed {
		if run.Lost == nil {
			continue
		}
		lost = append(lost, *run.Lost)
		named, err := runs.Named(run.Name)
		if err != nil || named.Lost == nil || *named.Lost != *run.Lost {
			t.Errorf("%s by its name is %v, %v", run.Name, named, err)
		}
	}
	if len(lost) == 0 || !slices.Equal(lost, record.LostWrites) {
		t.Errorf("%d writes are lost of the %d the fixed run made", len(lost), len(record.LostWrites))
	}
	for _, name := range []string{"", "seed", "seed 0", "seed x", "twin put write 1", "get write 1", "replay 12345", "write 3"} {
		if run, err := runs.Named(name); err == nil {
			t.Errorf("%q is a run: %v", name, run)
		}
	}
}
