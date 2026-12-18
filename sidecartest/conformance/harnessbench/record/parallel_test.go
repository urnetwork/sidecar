//go:build !ios_extension && !sidecar_http

// The proposer consumes only pinned benchmark counters, never a run's text.
package record

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// Isolate efforts and prompt bands. A probe for another provider version
// cannot change a field on a proposal that was already built.
func TestParallelPolicyProposalAndProbe(t *testing.T) {
	change := &sidecar.ComputePolicyModelChange{Provider: "synthetic", Model: "test", ProviderModelId: "v1"}
	pins := harnessbench.Provenance{Serving: harnessbench.ServingPin{Provider: "synthetic"}, Model: "test", ModelVersion: "v1"}
	report := &harnessbench.ParallelReport{Provenance: pins, Effort: "high", Foreground: time.Minute,
		Tasks:   []harnessbench.ParallelTask{{TaskId: "HB-2"}},
		Enabled: map[string]bool{"jobs": true, "park_calls": false, "push_child_answers": true, "ask_and_continue": false, "batch_reminders": true, "step_reviews": false}}
	var probes []FirstTokenSample
	sample := FirstTokenSample{Provider: "synthetic", Model: "test", Version: "v1", Effort: sidecar.InferEffortHigh, Tokens: 300}
	for i := 1; i <= 20; i++ {
		sample.Delay = time.Duration(i) * time.Second
		probes = append(probes, sample)
	}
	sample.Tokens = 8192
	probes = append(probes, sample)
	sample.Effort = sidecar.InferEffortLow
	sample.Delay = 500 * time.Millisecond
	probes = append(probes, sample)
	if err := ApplyParallelReport(change, "2026-12-15", report, probes); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(change.HarnessSettings)
	var settings sidecar.HarnessModelSettings
	if err != nil || json.Unmarshal(encoded, &settings) != nil || settings != *change.HarnessSettings {
		t.Fatalf("proposal %s %v", encoded, err)
	}
	if settings.FirstTokenP95.High.Under8K != 19000 || settings.FirstTokenP95.High.Under32K != 20000 ||
		settings.FirstTokenP95.Low.Under32K != 500 || settings.JobForegroundMs != 60000 || settings.AskAndContinue != sidecar.HarnessSwitchOff {
		t.Fatalf("settings %+v", settings)
	}
	probes[0].Version = "v2"
	if err := ApplyParallelReport(change, "2026-12-15", report, probes); err == nil || *change.HarnessSettings != settings {
		t.Fatal("mixed pins accepted")
	}
}

// Reading a checkpoint clones all counters and refuses incompleteness.
func TestParallelTraceCheckpoint(t *testing.T) {
	meter := &sidecar.HarnessParallelMeter{WallMs: 1000, WorkMs: 1200, ToolMs: 400, Waits: map[sidecar.HarnessWaitCause]int64{sidecar.HarnessWaitAgent: 500}}
	obs := &Observation{Parallel: meter}
	timeline := []harnessbench.ParallelStep{{Duration: time.Second}}
	trace, err := obs.ParallelTrace(timeline)
	if err != nil {
		t.Fatal(err)
	}
	timeline[0].Duration = 0
	meter.Waits[sidecar.HarnessWaitAgent] = 0
	if trace.Tools != 400*time.Millisecond || trace.Waits["agent"] != 500*time.Millisecond || trace.Steps[0].Duration != time.Second {
		t.Fatal("inconsistent counters")
	}
	obs.Incomplete = true
	if _, err := obs.ParallelTrace(timeline); !errors.Is(err, ErrCheckpointIncomplete) {
		t.Fatal(err)
	}
}
