//go:build !ios_extension && !sidecar_http

package record

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// DUE-14. Only what the held-out tasks admitted reaches the policy row, beside
// the settings another report of the release put there.
func TestDeadlinePolicyProposal(t *testing.T) {
	pins := harnessbench.Provenance{Serving: harnessbench.ServingPin{Provider: "synthetic"}, Model: "test", ModelVersion: "v1"}
	report := &harnessbench.DeadlineReport{Provenance: pins, Tasks: []harnessbench.DeadlineTask{{}},
		Proposal: harnessbench.DeadlineProposal{DriftTurns: 2, EstimatePercent: 200, WrapPercent: 15, Effort: "low"}, Decisions: map[string]harnessbench.SettingDecision{}}
	for _, name := range harnessbench.DeadlineSettingNames() {
		report.Decisions[name] = harnessbench.SettingDecision{Setting: name}
	}
	report.Decisions["deadline_drift"] = harnessbench.SettingDecision{Setting: "deadline_drift", Measured: true, Enabled: true}
	report.Decisions["deadline_correction"] = harnessbench.SettingDecision{Setting: "deadline_correction", Measured: true, Enabled: true}
	report.Decisions["deadline_wrap"] = harnessbench.SettingDecision{Setting: "deadline_wrap", Measured: true}
	report.Decisions["phase_steers"] = harnessbench.SettingDecision{Setting: "phase_steers", Measured: true}
	change := &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v1",
		HarnessSettings: &sidecar.HarnessModelSettings{MeasuredOn: "2026-12-14", Jobs: sidecar.HarnessSwitchOff}}
	if err := ApplyDeadlineReport(change, "2026-12-14", report); err != nil {
		t.Fatal(err)
	}
	want := sidecar.HarnessModelSettings{MeasuredOn: "2026-12-14", Jobs: sidecar.HarnessSwitchOff, PhaseSteers: sidecar.HarnessSwitchOff,
		DeadlineDriftTurns: 2, DeadlineEstimatePercent: 200}
	if *change.HarnessSettings != want {
		t.Fatalf("the row is %+v", *change.HarnessSettings)
	}

	for _, broken := range []func(*harnessbench.DeadlineReport){
		func(report *harnessbench.DeadlineReport) { report.Provenance.ModelVersion = "v2" },
		func(report *harnessbench.DeadlineReport) { report.Tasks = nil },
		func(report *harnessbench.DeadlineReport) {
			report.Decisions = map[string]harnessbench.SettingDecision{}
		},
	} {
		other := *report
		broken(&other)
		if err := ApplyDeadlineReport(change, "2026-12-14", &other); err == nil || *change.HarnessSettings != want {
			t.Fatal("a report of other pins or without its decisions was applied")
		}
	}
	if err := ApplyDeadlineReport(change, "2026-12-15", report); err == nil {
		t.Fatal("a row mixes two releases")
	}
}
