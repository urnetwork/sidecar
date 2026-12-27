//go:build !ios_extension && !sidecar_http

// What a sitting signs of a probe (§31.4): its result on the model's row, and the first-token times the router takes for
// the pair until a device has its own (§34.9). It proposes and signs nothing itself.
package record

import (
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// A probe's timed turns as the samples the p95 is taken from.
func probeSamples(report *harnessbench.ProbeReport) []FirstTokenSample {
	samples := make([]FirstTokenSample, 0, len(report.Timings))
	for _, timing := range report.Timings {
		samples = append(samples, FirstTokenSample{Provider: report.Serving.Provider, Model: report.Model, Version: report.ModelVersion,
			Effort: timing.Effort, Tokens: timing.Tokens, Delay: timing.Delay})
	}
	return samples
}

// The settings row with a passed probe's times, a new one where the pair has none measured yet.
func probeSettings(settings *sidecar.HarnessModelSettings, report *harnessbench.ProbeReport) (*sidecar.HarnessModelSettings, error) {
	times, err := firstTokenP95(&sidecar.ComputePolicyModelChange{Provider: report.Serving.Provider, Model: report.Model, ProviderModelId: report.ModelVersion}, probeSamples(report))
	if err != nil {
		return nil, err
	}
	row := sidecar.HarnessModelSettings{MeasuredOn: report.ProbedOn}
	if settings != nil {
		row = *settings
	}
	row.FirstTokenP95 = times
	return &row, nil
}

// The settings the bench measured of the pair before, which a probe that passes changes in nothing but its times (§5.4).
// None where the pair moved to another release or other weights, or the provider serves it another way now, since it is
// measured again there.
func heldSettings(model *sidecar.ComputePolicyModelChange, held *sidecar.ComputePolicyModel, report *harnessbench.ProbeReport) *sidecar.HarnessModelSettings {
	if held == nil || held.ProviderModelId != model.ProviderModelId || model.Weights != "" && model.Weights != held.Weights ||
		held.Probe != nil && held.Probe.Quantization != report.Serving.Quantization {
		return nil
	}
	return held.HarnessSettings
}

// Whether report is of this very release of the model at this provider.
func probeOf(report *harnessbench.ProbeReport, provider string, model string, providerModelId string) error {
	if report == nil || report.TurnCount == 0 || len(report.Timings) == 0 || report.Serving.Provider != provider || report.Model != model || report.ModelVersion != providerModelId {
		return errors.New("the probe is missing or of another provider, model or release")
	}
	return nil
}

// Puts the report on a proposed TEE model. held is the row the policy has for it now, nil for a new one, whose settings a
// change that names none keeps beside the new times. A pair that failed keeps no measurement, so its times stay in the
// report.
func ApplyProbeReport(model *sidecar.ComputePolicyModelChange, held *sidecar.ComputePolicyModel, report *harnessbench.ProbeReport) error {
	if model == nil {
		return errors.New("no model to propose")
	}
	if held != nil && held.Model != model.Model {
		return errors.New("the row the policy holds is of another model")
	}
	if err := probeOf(report, model.Provider, model.Model, model.ProviderModelId); err != nil {
		return err
	}
	settings := model.HarnessSettings
	if report.Passed() {
		if settings == nil {
			settings = heldSettings(model, held, report)
		}
		var err error
		if settings, err = probeSettings(settings, report); err != nil {
			return err
		}
	}
	model.Probe, model.HarnessSettings = report.Signed(), settings
	return nil
}

// Puts the report on a direct provider's model, as the policy holds it now, whose line a sitting replaces whole. A failure
// drops what was measured, and so does another quantization than the last probe's, which is measured again (§5.4).
func ApplyDirectProbeReport(provider string, model *sidecar.ComputePolicyDirectModel, report *harnessbench.ProbeReport) error {
	if model == nil {
		return errors.New("no model to propose")
	}
	if err := probeOf(report, provider, model.Model, model.ProviderModelId); err != nil {
		return err
	}
	if !report.Passed() {
		model.ClearBench()
		model.Probe = report.Signed()
		return nil
	}
	measured := model.HarnessSettings
	again := model.Probe != nil && model.Probe.Quantization != report.Serving.Quantization
	if again {
		measured = nil
	}
	settings, err := probeSettings(measured, report)
	if err != nil {
		return err
	}
	if again {
		model.ClearBench()
	}
	model.Probe, model.HarnessSettings = report.Signed(), settings
	return nil
}
