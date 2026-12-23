//go:build !ios_extension && !sidecar_http

// The Harness probe's signed result for a model at one provider (DESIGN-COMPUTE §31.4, R-AMP-2, D-AMP-3; §5.4, §6.4). A
// scripted probe runs before a pair of model and provider enters the bench (sidecartest/conformance/harnessbench), and a
// sitting signs what it came to on the model's row. A failure holds: the router sends no Harness run of that model to
// that provider until a later probe passes, and nothing measured at it stands. A row with no probe is one nobody has
// probed, which holds nothing back. Calls that are no Harness run's, those of an external harness at the gateway and a
// person's own single call, go on, since the probe speaks for the Harness's use of the model alone.

package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// One thing a model at a provider must do before the bench measures it (§31.4).
type HarnessProbeCheck string

const (
	// A tool call of each of the Harness's argument shapes parses.
	HarnessProbeArguments HarnessProbeCheck = "arguments"
	// Reasoning sent back is accepted and used, and again after the provider cleared or compacted the conversation.
	HarnessProbeReasoning HarnessProbeCheck = "reasoning"
	// A fresh session's first turn follows the prompt.
	HarnessProbeFirstTurn HarnessProbeCheck = "first_turn"
	// A parallel batch comes back whole.
	HarnessProbeBatch HarnessProbeCheck = "batch"
	// A long argument comes back whole.
	HarnessProbeLongArgument HarnessProbeCheck = "long_argument"
)

// Every check of the probe, in the order it reports them.
func HarnessProbeChecks() []HarnessProbeCheck {
	return []HarnessProbeCheck{HarnessProbeArguments, HarnessProbeReasoning, HarnessProbeFirstTurn, HarnessProbeBatch, HarnessProbeLongArgument}
}

// What a model that fails the check does, for the refusal a person reads. Empty for a check this release does not know.
func (self HarnessProbeCheck) fault() string {
	switch self {
	case HarnessProbeArguments:
		return "its tool calls do not parse"
	case HarnessProbeReasoning:
		return "it does not use the reasoning sent back to it"
	case HarnessProbeFirstTurn:
		return "a new session's first turn does not follow the prompt"
	case HarnessProbeBatch:
		return "a batch of tool calls does not come back whole"
	case HarnessProbeLongArgument:
		return "a long argument does not come back whole"
	}
	return ""
}

// The newest probe of one model at one provider.
type HarnessProbe struct {
	// The day it ran, as time.DateOnly writes it.
	ProbedOn string `json:"probed_on"`
	// How the provider said it served the weights then, or empty where it states nothing. Another one is served anew.
	Quantization string `json:"quantization,omitempty"`
	// The checks the model failed there, in HarnessProbeChecks' order. None is a pass.
	Failed []HarnessProbeCheck `json:"failed,omitempty"`
}

// Whether the newest probe failed. A pair nobody has probed has not failed.
func (self *HarnessProbe) Refuses() bool {
	return self != nil && 0 < len(self.Failed)
}

// Whether the row can be signed: a calendar day, and known checks, each once and in order.
func (self *HarnessProbe) valid() bool {
	if self == nil {
		return true
	}
	if _, err := time.Parse(time.DateOnly, self.ProbedOn); err != nil {
		return false
	}
	at := 0
	for _, check := range self.Failed {
		index := slices.Index(HarnessProbeChecks()[at:], check)
		if index < 0 {
			return false
		}
		at += index + 1
	}
	return true
}

// A copy sharing nothing.
func (self *HarnessProbe) clone() *HarnessProbe {
	if self == nil {
		return nil
	}
	clone := *self
	clone.Failed = slices.Clone(self.Failed)
	return &clone
}

// The exact signed row.
func (self *HarnessProbe) same(other *HarnessProbe) bool {
	return self == other || self != nil && other != nil && self.ProbedOn == other.ProbedOn &&
		self.Quantization == other.Quantization && slices.Equal(self.Failed, other.Failed)
}

// Why the Harness does not run on the model there, or empty where it may.
func (self *HarnessProbe) Refusal() string {
	if !self.Refuses() {
		return ""
	}
	faults := make([]string, 0, len(self.Failed))
	for _, check := range self.Failed {
		faults = append(faults, check.fault())
	}
	return "it failed the Harness probe there on " + self.ProbedOn + ": " + strings.Join(faults, "; ")
}

// Whether a row's probe can stand beside what the row says was measured. A model that fails is not measured, so a
// failure stands beside no measurement (§31.4).
func harnessProbeRowValid(probe *HarnessProbe, measured bool) bool {
	return probe.valid() && !(probe.Refuses() && measured)
}

// Whether a TEE row carries anything the bench measured.
func (self *ComputePolicyModel) benchMeasured() bool {
	return self.Measured || self.LegacyHarness != "" || self.HarnessSettings != nil || self.Amplifiers != (InferAmplifiers{}) ||
		0 < len(self.BenchCache) || self.BenchScore != nil
}

// Whether a direct row carries anything the bench measured.
func (self *ComputePolicyDirectModel) benchMeasured() bool {
	return self.Measured || self.LegacyHarness != "" || self.HarnessSettings != nil || self.Amplifiers != (InferAmplifiers{}) ||
		0 < len(self.BenchCache)
}

// Whether the row holds anything the bench measured before day, as time.DateOnly writes it. What names no day of its own
// has the row's, and a row that names none counts as older than any.
func (self *ComputePolicyModel) benchedBefore(day string) bool {
	undated := *self
	undated.HarnessSettings = nil
	return self.HarnessSettings != nil && self.HarnessSettings.MeasuredOn < day || undated.benchMeasured() && self.MeasuredOn < day
}

// As the TEE row's.
func (self *ComputePolicyDirectModel) benchedBefore(day string) bool {
	undated := *self
	undated.HarnessSettings = nil
	return self.HarnessSettings != nil && self.HarnessSettings.MeasuredOn < day || undated.benchMeasured() && self.MeasuredOn < day
}

// Drops what the bench measured, since a failed pair has none until it passes and is measured again. The frontier mark
// is no measurement and stays.
func (self *ComputePolicyModel) clearBench() {
	self.HarnessStrength, self.LegacyHarness = "", ""
	self.Measured, self.MeasuredOn = false, ""
	self.HarnessSettings, self.Amplifiers = nil, InferAmplifiers{}
	self.BenchCache, self.BenchTasks, self.BenchScore = nil, "", nil
}

// As the TEE row's, for the direct line a sitting puts whole.
func (self *ComputePolicyDirectModel) ClearBench() {
	self.HarnessStrength, self.LegacyHarness = "", ""
	self.Measured, self.MeasuredOn = false, ""
	self.HarnessSettings, self.Amplifiers, self.BenchCache = nil, InferAmplifiers{}, nil
}

// The newest probe the policy signs for a model at a TEE or a direct provider, nil where it signs none.
func (self *ComputePolicy) HarnessProbe(provider string, model string) *HarnessProbe {
	if self == nil {
		return nil
	}
	if tee := self.Provider(provider); tee != nil {
		if row := tee.Model(model); row != nil {
			return row.Probe
		}
		return nil
	}
	if direct := self.DirectProvider(provider); direct != nil {
		if row := direct.Model(model); row != nil {
			return row.Probe
		}
	}
	return nil
}

// Marks a call of the bench's own probe, the one Harness call a failed pair still takes, since only a probe that passes
// lifts the failure. The route then also sends an assistant's reasoning back where the API has a field for it, which no
// other call does. An in-process hint, never part of the recorded request or read from a caller's JSON.
func (self *InferRequest) SetHarnessProbe(probe bool) {
	self.harnessProbe = probe
}

// Whether a failed probe refuses the call: every call but a gateway's, which carries another harness's request, the
// probe's own, and a person's single call, which is no Harness run.
func (self *InferRequest) harnessProbed() bool {
	return self != nil && self.Binding == nil && self.gatewayForm == "" && !self.harnessProbe && !self.outsideHarness
}

// Refuses policy while HarnessProbeSignable is off if any model row carries a probe, naming the first such model and
// its provider alone, as checkTeeTransport does.
func (self *ComputePolicyBuilder) checkHarnessProbes(policy *ComputePolicy) error {
	if self.settings.HarnessProbeSignable {
		return nil
	}
	refuse := func(provider string, model string) error {
		return computePolicyBuildError(errComputePolicyBuildProbe,
			"model %s of %s carries a probe before every release in use reads it (HarnessProbeSignable)", model, provider)
	}
	for _, provider := range policy.Providers {
		for _, model := range provider.Models {
			if model.Probe != nil {
				return refuse(provider.Id, model.Model)
			}
		}
	}
	for _, provider := range policy.Direct.Providers {
		for _, model := range provider.Models {
			if model.Probe != nil {
				return refuse(provider.Slug, model.Model)
			}
		}
	}
	return nil
}

// What a sitting that puts a provider or the direct line whole must keep of the probes before it (§31.4). A failed probe
// leaves by a later probe alone, so a model that failed may not come back unprobed or under an older probe. And a model
// the provider serves another way since its last probe is measured again, so nothing measured before the new probe stays.
func computePolicyCheckProbeMoves(policy *ComputePolicy, previous *ComputePolicy) error {
	if previous == nil {
		return nil
	}
	check := func(provider string, model string, probe *HarnessProbe, benchedBefore func(day string) bool) error {
		before := previous.HarnessProbe(provider, model)
		// a day as DateOnly writes it sorts as it dates
		if before.Refuses() && (probe == nil || probe.ProbedOn < before.ProbedOn) {
			return computePolicyBuildError(errComputePolicyBuildProbe,
				"model %s of %s failed its probe on %s, which only a probe of that day or later replaces", model, provider, before.ProbedOn)
		}
		if before != nil && probe != nil && before.Quantization != probe.Quantization && benchedBefore(probe.ProbedOn) {
			return computePolicyBuildError(errComputePolicyBuildProbe,
				"model %s of %s is served another way since its probe on %s, so what was measured before that day may not be signed beside it", model, provider, probe.ProbedOn)
		}
		return nil
	}
	for _, provider := range policy.Providers {
		for _, model := range provider.Models {
			if err := check(provider.Id, model.Model, model.Probe, model.benchedBefore); err != nil {
				return err
			}
		}
	}
	for _, provider := range policy.Direct.Providers {
		for _, model := range provider.Models {
			if err := check(provider.Slug, model.Model, model.Probe, model.benchedBefore); err != nil {
				return err
			}
		}
	}
	return nil
}

// The models that failed their newest probe in previous and that policy no longer lists, for the sitting's notes. No row
// is left to hold such a failure, and a model nobody has probed is not refused, so it is probed before it is listed again.
func computePolicyFailedProbesDropped(policy *ComputePolicy, previous *ComputePolicy) []string {
	notes := []string{}
	if previous == nil {
		return notes
	}
	dropped := func(provider string, model string, probe *HarnessProbe, listed bool) {
		if probe.Refuses() && !listed {
			notes = append(notes, fmt.Sprintf("model %s of %s leaves with the probe it failed on %s: probe it before it is listed again", model, provider, probe.ProbedOn))
		}
	}
	for _, provider := range previous.Providers {
		for _, model := range provider.Models {
			now := policy.Provider(provider.Id)
			dropped(provider.Id, model.Model, model.Probe, now != nil && now.Model(model.Model) != nil)
		}
	}
	for _, provider := range previous.Direct.Providers {
		for _, model := range provider.Models {
			now := policy.DirectProvider(provider.Slug)
			dropped(provider.Slug, model.Model, model.Probe, now != nil && now.Model(model.Model) != nil)
		}
	}
	return notes
}
