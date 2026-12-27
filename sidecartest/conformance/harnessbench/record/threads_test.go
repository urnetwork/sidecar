//go:build !ios_extension && !sidecar_http

package record

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// A measured decision sets the switch either way, an open one leaves the Harness's own, and another model's changes
// nothing.
func TestApplyThreadAsks(t *testing.T) {
	const day = "2026-12-14"
	pins := harnessbench.Provenance{Serving: harnessbench.ServingPin{Provider: "synthetic"}, Model: "leaves", ModelVersion: "leaves-1"}
	change := func() *sidecar.ComputePolicyModelChange {
		return &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "leaves", ProviderModelId: "leaves-1"}
	}
	for _, test := range []struct {
		decision harnessbench.SettingDecision
		want     sidecar.HarnessSwitch
	}{
		{decision: harnessbench.SettingDecision{Setting: ThreadAsksSetting, Measured: true, Enabled: true}, want: sidecar.HarnessSwitchOn},
		{decision: harnessbench.SettingDecision{Setting: ThreadAsksSetting, Measured: true}, want: sidecar.HarnessSwitchOff},
		{decision: harnessbench.SettingDecision{Setting: ThreadAsksSetting}, want: sidecar.HarnessSwitchDefault},
	} {
		model := change()
		if err := ApplyThreadAsks(model, day, pins, &test.decision); err != nil {
			t.Fatal(err)
		}
		if model.HarnessSettings.RequireAsks != test.want || model.HarnessSettings.MeasuredOn != day {
			t.Errorf("%+v sets %+v", test.decision, model.HarnessSettings)
		}
	}
	other, dated := pins, change()
	other.Model = "another"
	dated.HarnessSettings = &sidecar.HarnessModelSettings{MeasuredOn: "2026-12-01"}
	enabled := &harnessbench.SettingDecision{Setting: ThreadAsksSetting, Measured: true, Enabled: true}
	for name, err := range map[string]error{
		"another model":   ApplyThreadAsks(change(), day, other, enabled),
		"another setting": ApplyThreadAsks(change(), day, pins, &harnessbench.SettingDecision{Setting: "memory"}),
		"another release": ApplyThreadAsks(dated, day, pins, enabled),
		"no date":         ApplyThreadAsks(change(), "", pins, enabled),
	} {
		if err == nil {
			t.Errorf("%s was applied", name)
		}
	}
}
