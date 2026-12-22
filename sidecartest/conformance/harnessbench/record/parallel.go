//go:build !ios_extension && !sidecar_http

// The closed bench's numeric observations and its unsigned proposal to the
// existing policy builder. No fixture or caller can change a live catalog.
package record

import (
	"errors"
	"math"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Combine the authenticated cumulative meter of the run's last message with the closed
// fixture's dependency timeline. An incomplete writer cut earns no report.
func (self *Observation) ParallelTrace(steps []harnessbench.ParallelStep) (harnessbench.ParallelTrace, error) {
	if self == nil || self.Incomplete || self.Parallel == nil || len(steps) == 0 {
		return harnessbench.ParallelTrace{}, ErrCheckpointIncomplete
	}
	meter := self.Parallel
	const maxMs = math.MaxInt64 / int64(time.Millisecond)
	if meter.WorkMs < 0 || maxMs < meter.WorkMs || meter.ToolMs < 0 || meter.WorkMs < meter.ToolMs {
		return harnessbench.ParallelTrace{}, ErrCheckpointInvalid
	}
	trace := harnessbench.ParallelTrace{Work: time.Duration(meter.WorkMs) * time.Millisecond, Tools: time.Duration(meter.ToolMs) * time.Millisecond,
		Waits: map[string]time.Duration{}, Steps: slices.Clone(steps)}
	for i := range trace.Steps {
		trace.Steps[i].Needs = slices.Clone(trace.Steps[i].Needs)
	}
	for cause, ms := range meter.Waits {
		if ms < 0 || maxMs < ms {
			return harnessbench.ParallelTrace{}, ErrCheckpointInvalid
		}
		trace.Waits[string(cause)] = time.Duration(ms) * time.Millisecond
	}
	return trace, nil
}

// Timing of an admitted synthetic probe. Tokens is the rendered prompt size.
// No text or credential crosses into the policy input.
type FirstTokenSample struct {
	Provider string
	Model    string
	Version  string
	Effort   sidecar.InferEffort
	Tokens   int64
	Delay    time.Duration
}

// One provider version and effort in the same four bands used by the router.
type probeBand struct {
	effort sidecar.InferEffort
	band   int
}

// Select the nearest-rank p95 independently per effort and size. Reject a
// mixed version rather than blaming a different provider for a slow call.
func firstTokenP95(model *sidecar.ComputePolicyModelChange, samples []FirstTokenSample) (sidecar.InferEffortTimings, error) {
	times := sidecar.InferEffortTimings{}
	groups := map[probeBand][]time.Duration{}
	for _, sample := range samples {
		if sample.Provider != model.Provider || sample.Model != model.Model || sample.Version != model.ProviderModelId ||
			sample.Delay <= 0 || sample.Tokens < 0 || !sample.Effort.Valid() {
			return times, errors.New("invalid first-token probe")
		}
		key := probeBand{effort: sample.Effort, band: sidecar.HarnessPromptSizeBand(sample.Tokens)}
		groups[key] = append(groups[key], sample.Delay)
	}
	for key, delays := range groups {
		slices.Sort(delays)
		delay := delays[(95*len(delays)-1)/100]
		row := times.For(key.effort)
		field := [...]*int64{&row.Under8K, &row.Under32K, &row.Through128K, &row.Over128K}[key.band]
		*field = max(int64(1), delay.Milliseconds())
	}
	return times, nil
}

// Attach the calibrated decisions only to the proposed provider model.
// Signature validation and installation remain with the existing pipeline.
func ApplyParallelReport(model *sidecar.ComputePolicyModelChange, measuredOn string, report *harnessbench.ParallelReport, samples []FirstTokenSample) error {
	if model == nil || report == nil || model.Provider == "" || model.Model == "" || model.ProviderModelId == "" ||
		model.Provider != report.Provenance.Serving.Provider || model.Model != report.Provenance.Model ||
		model.ProviderModelId != report.Provenance.ModelVersion || report.Foreground < 30*time.Second || len(report.Tasks) == 0 {
		return errors.New("parallel report is missing or for another model")
	}
	if _, err := time.Parse(time.DateOnly, measuredOn); err != nil {
		return err
	}
	effort := sidecar.InferEffort(report.Effort)
	if !effort.Valid() {
		return errors.New("missing calibrated effort")
	}
	row := sidecar.HarnessModelSettings{}
	if model.HarnessSettings != nil {
		row = *model.HarnessSettings
		if row.MeasuredOn != "" && row.MeasuredOn != measuredOn || row.Effort != "" && row.Effort != effort {
			return errors.New("parallel report differs from the settings release")
		}
	}
	row.MeasuredOn, row.Effort = measuredOn, effort
	for name, field := range map[string]*sidecar.HarnessSwitch{
		"park_calls": &row.ParkCalls, "ask_and_continue": &row.AskAndContinue, "jobs": &row.Jobs,
		"push_child_answers": &row.PushChildAnswers, "batch_reminders": &row.BatchReminders, "step_reviews": &row.StepReviews,
	} {
		enabled, ok := report.Enabled[name]
		if !ok {
			return errors.New("incomplete parallel settings")
		}
		*field = sidecar.HarnessSwitchOff
		if enabled {
			*field = sidecar.HarnessSwitchOn
		}
	}
	row.JobForegroundMs = report.Foreground.Milliseconds()
	if len(samples) > 0 {
		times, err := firstTokenP95(model, samples)
		if err != nil {
			return err
		}
		row.FirstTokenP95 = times
	}
	model.HarnessSettings = &row
	return nil
}
