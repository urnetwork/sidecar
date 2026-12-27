//go:build !ios_extension && !sidecar_http

// The bench's decision on whether a model must report every ask, on its way to the signed policy (§36.17).
package record

import (
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// The setting MeasureSetting runs for it.
const ThreadAsksSetting = "require_asks"

// Sets on the proposed provider model what the held-out tasks decided under pins. One they could not decide stays the
// Harness's own. Signing and installing remain with the policy's pipeline.
func ApplyThreadAsks(model *sidecar.ComputePolicyModelChange, measuredOn string, pins harnessbench.Provenance, decision *harnessbench.SettingDecision) error {
	if model == nil || decision == nil || decision.Setting != ThreadAsksSetting || model.Provider == "" || model.Model == "" || model.ProviderModelId == "" ||
		model.Provider != pins.Serving.Provider || model.Model != pins.Model || model.ProviderModelId != pins.ModelVersion {
		return errors.New("the asks decision is missing or for another model")
	}
	if _, err := time.Parse(time.DateOnly, measuredOn); err != nil {
		return err
	}
	row := sidecar.HarnessModelSettings{}
	if model.HarnessSettings != nil {
		row = *model.HarnessSettings
		if row.MeasuredOn != "" && row.MeasuredOn != measuredOn {
			return errors.New("the asks decision differs from the settings release")
		}
	}
	row.MeasuredOn, row.RequireAsks = measuredOn, sidecar.HarnessSwitchDefault
	if decision.Measured {
		row.RequireAsks = sidecar.HarnessSwitchOff
		if decision.Enabled {
			row.RequireAsks = sidecar.HarnessSwitchOn
		}
	}
	model.HarnessSettings = &row
	return nil
}
