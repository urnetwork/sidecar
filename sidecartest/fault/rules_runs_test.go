package fault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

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
