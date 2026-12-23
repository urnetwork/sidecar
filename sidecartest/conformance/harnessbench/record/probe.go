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

// Whether report is of this very release of the model at this provider.
func probeOf(report *harnessbench.ProbeReport, provider string, model string, providerModelId string) error {
	if report == nil || report.TurnCount == 0 || len(report.Timings) == 0 || report.Serving.Provider != provider || report.Model != model || report.ModelVersion != providerModelId {
		return errors.New("the probe is missing or of another provider, model or release")
	}
	return nil
}

// Puts the report on a proposed TEE model. A pair that failed keeps no measurement, so its times stay in the report.
func ApplyProbeReport(model *sidecar.ComputePolicyModelChange, report *harnessbench.ProbeReport) error {
	if model == nil {
		return errors.New("no model to propose")
	}
	if err := probeOf(report, model.Provider, model.Model, model.ProviderModelId); err != nil {
		return err
	}
	settings := model.HarnessSettings
	if report.Passed() {
		var err error
		if settings, err = probeSettings(settings, report); err != nil {
			return err
		}
	}
	model.Probe, model.HarnessSettings = report.Signed(), settings
	return nil
}

// Puts the report on a direct provider's model, whose line a sitting replaces whole. A failure drops what was measured.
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
	settings, err := probeSettings(model.HarnessSettings, report)
	if err != nil {
		return err
	}
	model.Probe, model.HarnessSettings = report.Signed(), settings
	return nil
}
