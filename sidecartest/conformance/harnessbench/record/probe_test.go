//go:build !ios_extension && !sidecar_http

package record

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// A passed probe signs its day and its times beside what was measured, a failed one its checks and nothing measured,
// and a probe of another pair changes neither row.
func TestProbeReportBecomesTheSignedRow(t *testing.T) {
	report := &harnessbench.ProbeReport{Serving: harnessbench.ServingPin{Provider: "synthetic", Quantization: "fp8"}, Model: "test", ModelVersion: "v1",
		Effort: sidecar.InferEffortHigh, ProbedOn: "2026-12-20", TurnCount: 2, Timings: []harnessbench.ProbeTiming{
			{Effort: sidecar.InferEffortHigh, Tokens: 300, Delay: 2 * time.Second}, {Effort: sidecar.InferEffortHigh, Tokens: 40_000, Delay: 5 * time.Second}}}
	measured := &sidecar.HarnessModelSettings{MeasuredOn: "2026-12-01", QuestionCap: 3}
	change := &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v1"}
	direct := &sidecar.ComputePolicyDirectModel{Model: "test", ProviderModelId: "v1", Measured: true, HarnessStrength: sidecar.HarnessStrengthWeak, HarnessSettings: measured}
	if err := ApplyProbeReport(change, nil, report); err != nil {
		t.Fatal(err)
	}
	if err := ApplyDirectProbeReport("synthetic", direct, report); err != nil {
		t.Fatal(err)
	}
	if change.Probe.Refuses() || change.Probe.ProbedOn != "2026-12-20" || change.HarnessSettings.MeasuredOn != "2026-12-20" ||
		change.HarnessSettings.FirstTokenP95.High.Under8K != 2000 || change.HarnessSettings.FirstTokenP95.High.Through128K != 5000 {
		t.Errorf("the proposal %+v %+v", change.Probe, change.HarnessSettings)
	}
	if !direct.Measured || direct.HarnessSettings.QuestionCap != 3 || direct.HarnessSettings.MeasuredOn != "2026-12-01" ||
		direct.HarnessSettings.FirstTokenP95.High.Under8K != 2000 || measured.FirstTokenP95 != (sidecar.InferEffortTimings{}) {
		t.Errorf("the direct row %+v %+v", direct, direct.HarnessSettings)
	}

	report.Failures = []harnessbench.ProbeFailure{{Check: sidecar.HarnessProbeReasoning}}
	failing := &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v1"}
	if err := ApplyProbeReport(failing, nil, report); err != nil || !failing.Probe.Refuses() || failing.HarnessSettings != nil {
		t.Errorf("a failure proposes %+v %+v, %v", failing.Probe, failing.HarnessSettings, err)
	}
	if err := ApplyDirectProbeReport("synthetic", direct, report); err != nil || !direct.Probe.Refuses() || direct.Measured || direct.HarnessSettings != nil {
		t.Errorf("a failure left the direct row %+v, %v", direct, err)
	}
	other := &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v2"}
	if err := ApplyProbeReport(other, nil, report); err == nil || other.Probe != nil {
		t.Error("a probe of another release was taken")
	}
	if err := ApplyDirectProbeReport("elsewhere", direct, report); err == nil {
		t.Error("a probe of another provider was taken")
	}
}

// A second pass of the same serving changes the measured row's times alone. One of another quantization starts from
// nothing measured, on a TEE row and on a direct one.
func TestProbeReportKeepsWhatTheSameServingMeasured(t *testing.T) {
	report := func(quantization string) *harnessbench.ProbeReport {
		return &harnessbench.ProbeReport{Serving: harnessbench.ServingPin{Provider: "synthetic", Quantization: quantization}, Model: "test", ModelVersion: "v1",
			Effort: sidecar.InferEffortHigh, ProbedOn: "2026-12-20", TurnCount: 2, Timings: []harnessbench.ProbeTiming{
				{Effort: sidecar.InferEffortHigh, Tokens: 300, Delay: 2 * time.Second}}}
	}
	measured := &sidecar.HarnessModelSettings{MeasuredOn: "2026-12-01", QuestionCap: 3}
	last := &sidecar.HarnessProbe{ProbedOn: "2026-12-01", Quantization: "fp8"}
	for _, row := range []struct {
		name              string
		quantization, pin string
		held              *sidecar.HarnessProbe
		wantCap           int64
		wantDay           string
		wantMeasured      bool
	}{
		{"the same serving", "fp8", "v1", last, 3, "2026-12-01", true},
		{"a serving measured before anyone probed it", "fp8", "v1", nil, 3, "2026-12-01", true},
		{"another quantization", "int4", "v1", last, 0, "2026-12-20", false},
		{"another release", "fp8", "v0", last, 0, "2026-12-20", true},
	} {
		change := &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v1"}
		held := &sidecar.ComputePolicyModel{Model: "test", ProviderModelId: row.pin, Measured: true, MeasuredOn: "2026-12-01", HarnessSettings: measured, Probe: row.held}
		if err := ApplyProbeReport(change, held, report(row.quantization)); err != nil {
			t.Fatal(err)
		}
		if settings := change.HarnessSettings; settings.QuestionCap != row.wantCap || settings.MeasuredOn != row.wantDay || settings.FirstTokenP95.High.Under8K != 2000 {
			t.Errorf("%s: the proposal holds %+v", row.name, settings)
		}
		if row.pin != "v1" {
			// a direct row is the held one itself, whose release the report must name
			continue
		}
		direct := &sidecar.ComputePolicyDirectModel{Model: "test", ProviderModelId: "v1", Measured: true, MeasuredOn: "2026-12-01", HarnessStrength: sidecar.HarnessStrengthWeak,
			HarnessSettings: measured, Probe: row.held}
		if err := ApplyDirectProbeReport("synthetic", direct, report(row.quantization)); err != nil {
			t.Fatal(err)
		}
		if direct.Measured != row.wantMeasured || direct.HarnessSettings.QuestionCap != row.wantCap || direct.HarnessSettings.MeasuredOn != row.wantDay ||
			direct.HarnessSettings.FirstTokenP95.High.Under8K != 2000 || direct.Probe.Quantization != row.quantization {
			t.Errorf("%s: the direct row holds %+v %+v", row.name, direct, direct.HarnessSettings)
		}
	}
	if measured.FirstTokenP95 != (sidecar.InferEffortTimings{}) {
		t.Error("the report changed the settings the policy holds")
	}
	if err := ApplyProbeReport(&sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v1"}, &sidecar.ComputePolicyModel{Model: "other"}, report("fp8")); err == nil {
		t.Error("another model's row was taken for the one the policy holds")
	}
}
