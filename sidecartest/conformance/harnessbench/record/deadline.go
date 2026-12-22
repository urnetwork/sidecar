//go:build !ios_extension && !sidecar_http

// A deadline report's admitted settings on their way to the signed policy (§35.21).
package record

import (
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Attach what the held-out tasks admitted to the proposed provider model. A
// setting they turned down is off, and one they could not decide stays the
// harness's own. Signing and installing remain with the policy's pipeline.
func ApplyDeadlineReport(model *sidecar.ComputePolicyModelChange, measuredOn string, report *harnessbench.DeadlineReport) error {
	if model == nil || report == nil || model.Provider == "" || model.Model == "" || model.ProviderModelId == "" ||
		model.Provider != report.Provenance.Serving.Provider || model.Model != report.Provenance.Model ||
		model.ProviderModelId != report.Provenance.ModelVersion || len(report.Tasks) == 0 {
		return errors.New("deadline report is missing or for another model")
	}
	if _, err := time.Parse(time.DateOnly, measuredOn); err != nil {
		return err
	}
	row := sidecar.HarnessModelSettings{}
	if model.HarnessSettings != nil {
		row = *model.HarnessSettings
		if row.MeasuredOn != "" && row.MeasuredOn != measuredOn {
			return errors.New("deadline report differs from the settings release")
		}
	}
	row.MeasuredOn = measuredOn
	row.DeadlineClock, row.DeadlineEffort = "", ""
	row.DeadlineDriftTurns, row.DeadlineEstimatePercent, row.DeadlineWrapPercent = 0, 0, 0
	for _, name := range harnessbench.DeadlineSettingNames() {
		decision, ok := report.Decisions[name]
		if !ok || decision.Setting != name {
			return errors.New("incomplete deadline settings")
		}
		toggle := sidecar.HarnessSwitchDefault
		if decision.Measured {
			toggle = sidecar.HarnessSwitchOff
			if decision.Enabled {
				toggle = sidecar.HarnessSwitchOn
			}
		}
		switch name {
		case "phase_steers":
			row.PhaseSteers = toggle
		case "deadline_reminders":
			row.DeadlineReminders = toggle
		case "require_passes":
			row.RequirePasses = toggle
		case "refuse_later":
			row.RefuseLater = toggle
		}
		if toggle != sidecar.HarnessSwitchOn {
			continue
		}
		switch name {
		case "phase_only":
			row.DeadlineClock = string(harnessbench.DeadlinePhase)
		case "deadline_drift":
			row.DeadlineDriftTurns = report.Proposal.DriftTurns
		case "deadline_correction":
			row.DeadlineEstimatePercent = report.Proposal.EstimatePercent
		case "deadline_wrap":
			row.DeadlineWrapPercent = report.Proposal.WrapPercent
		case "deadline_effort":
			row.DeadlineEffort = sidecar.InferEffort(report.Proposal.Effort)
		}
	}
	if row.DeadlineEffort != "" && !row.DeadlineEffort.Valid() {
		return errors.New("missing deadline effort")
	}
	model.HarnessSettings = &row
	return nil
}
