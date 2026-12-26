package fault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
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

// A seed that fails writes its trace, and a first seed that fails leaves the others to run; what failed beside the
// schedule fails the report too, and the first record of a run stands.
func TestRowRunsKeepAFailure(t *testing.T) {
	registration := &Registration{Row: "FS-2", Tiers: []Tier{TierT2}, Build: func(net *Net) *Schedule {
		return &Schedule{Id: "toy", Tiers: []Tier{TierT2}, Steps: []*Step{{Actor: "writerA", Action: func(ctx context.Context, net *sidecartest.Net) error {
			return errors.New("the toy fails")
		}}}}
	}}
	settings := DefaultRuleSettings()
	settings.Seeds = seedRange(2)
	settings.TraceDirectory = t.TempDir()
	report := makeRowRuns(t, registration, settings, func(record *RowRunRecord) {
		if record.Run == "seed 2" {
			record.Problems = []string{"its Net's close failed"}
		}
	})
	if len(report.Failures) != 3 || len(report.Errors) != 1 || len(report.Explore.Seeds) != 2 || len(report.Explore.TracePaths) != 2 {
		t.Fatalf("%d failures, %d errors: %s", len(report.Failures), len(report.Errors), report)
	}
	for _, path := range report.Explore.TracePaths {
		if filepath.Dir(path) != settings.TraceDirectory {
			t.Errorf("a trace went to %s", path)
		}
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
	runs, err := NewRowRuns(registration, settings)
	if err != nil {
		t.Fatal(err)
	}
	runs.Record(&RowRunRecord{Run: FixedRunName, Problems: []string{"first"}})
	runs.Record(&RowRunRecord{Run: FixedRunName})
	if problems := runs.Recorded(FixedRunName).Problems; len(problems) != 1 {
		t.Errorf("a run was written over: %v", problems)
	}
}

// Makes every run of registration's case, the last that can be made first, each from the records alone.
func makeRowRuns(t *testing.T, registration *Registration, settings *RuleSettings, change func(record *RowRunRecord)) *RowReport {
	t.Helper()
	lines := [][]byte{}
	for {
		runs, err := NewRowRuns(registration, settings)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			record := &RowRunRecord{}
			if err := json.Unmarshal(line, record); err != nil {
				t.Fatal(err)
			}
			runs.Record(record)
		}
		listed, more := runs.Runs()
		var next *RowRun
		for _, run := range listed {
			if runs.Recorded(run.Name) == nil && runs.Ready(run) {
				next = run
			}
		}
		if next == nil {
			if more {
				t.Fatal("runs are still to be shown, and none can be made")
			}
			return runs.Report()
		}
		record, err := runs.Run(t.Context(), next, settings.Net)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(record)
		}
		record.Trim()
		line, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
}
