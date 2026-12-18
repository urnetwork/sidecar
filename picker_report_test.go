//go:build !ios_extension

// Public comparison files and replay against frozen prices.
package sidecar

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// The public files reproduce both the old projection and the worse measurement.
// Refreshes keep the seven reference cells and the phone first.
func TestPickerPublicReport(t *testing.T) {
	release, results := pickerTestRelease()
	for i := range results.Cells[1].Trials {
		results.Cells[1].Trials[i].Counts.Useful.Tokens.Fresh = 40
	}
	release.Models[1].Quantization = "q4"
	release.Models = append(release.Models, PickerModel{Id: "phone", Provider: "local", Route: "local", Serving: "one", Price: PickerPrice{Watts: 4}})
	report, err := release.Report(results, 90)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Rows) != 21 || report.SpentNanoUsd != 90 || len(report.Coverage) != 7 {
		t.Fatalf("incomplete report %+v", report.Coverage)
	}
	found := false
	for _, row := range report.Rows {
		if row.Current.Combination == "worker" && row.Current.Task == PickerFiles {
			found = true
			if row.Current.Display != "0.80×" || !row.Current.Stale || row.Projection.Display != "20× · projected" {
				t.Fatalf("missing comparison %+v", row)
			}
		}
	}
	if !found {
		t.Fatal("missing measured cell")
	}
	for _, coverage := range report.Coverage {
		if coverage.Task == PickerFiles && (coverage.Measured != 2 || coverage.Stale != 1 || coverage.Untagged != 1) {
			t.Fatalf("wrong coverage %+v", coverage)
		}
	}
	steps := report.RefreshOrder(release, []string{"phone"}, []PickerCell{{Task: PickerResearch, Combination: "worker"}})
	if len(steps) != 20 || steps[5].Combination != "baseline" || steps[6].Combination != "phone" ||
		steps[12].Combination != "phone" || steps[13] != (PickerCell{Task: PickerResearch, Combination: "worker"}) {
		t.Fatalf("refresh order %+v", steps)
	}
	public, err := json.Marshal([]any{release, results})
	if err != nil {
		t.Fatal(err)
	}
	var decoded PickerRelease
	var counts PickerResults
	inputs := []any{&decoded, &counts}
	if err := json.NewDecoder(bytes.NewReader(public)).Decode(&inputs); err != nil {
		t.Fatal(err)
	}
	again, err := decoded.Report(&counts, 90)
	if err != nil || !reflect.DeepEqual(report, again) {
		t.Fatalf("published inputs disagree %v", err)
	}
}
