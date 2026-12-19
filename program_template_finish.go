//go:build !ios_extension && !sidecar_http

// A green process is only one input to a template's own completion criteria.
// These observations come from the isolated checker and the signed host reader.
package sidecar

import (
	"fmt"
	"maps"
	"slices"
	"time"
)

// Missing jobs and skipped jobs are failures even when the host would treat
// them as passing. New and changed tests need five shuffled passes.
type ProgramTemplateCiEvidence struct {
	Required      []string
	Conclusions   map[string]string
	ChangedTests  map[string][5]bool
	FastDurations []time.Duration
	FastLimit     time.Duration
	PinsVerified  bool
	Frozen        bool
	WorkflowLint  bool
	ColdRun       bool
	Weekly        bool
}

// A single aggregate result. This decision never sets branch protection.
func (self *ProgramTemplateCiEvidence) check() error {
	if self == nil || len(self.Required) == 0 || !self.PinsVerified || !self.Frozen || !self.WorkflowLint || self.Weekly && !self.ColdRun {
		return fmt.Errorf("missing frozen workflow or cold run evidence")
	}
	seen := map[string]bool{}
	for _, job := range self.Required {
		if job == "" || seen[job] || self.Conclusions[job] != "success" {
			return fmt.Errorf("ur-gate: required job %q did not succeed", job)
		}
		seen[job] = true
	}
	for _, id := range slices.Sorted(maps.Keys(self.ChangedTests)) {
		runs := self.ChangedTests[id]
		if id == "" || slices.Contains(runs[:], false) {
			return fmt.Errorf("test %s failed the five shuffled runs", id)
		}
	}
	if measured, ok := self.percentile(); !ok || measured >= self.FastLimit {
		return fmt.Errorf("fast loop did not meet its p90 budget")
	}
	return nil
}

// The same ordered sample determines both the gate and its display.
func (self *ProgramTemplateCiEvidence) percentile() (time.Duration, bool) {
	if self == nil || self.FastLimit <= 0 || len(self.FastDurations) == 0 {
		return 0, false
	}
	durations := slices.Clone(self.FastDurations)
	slices.Sort(durations)
	return durations[(len(durations)*9-1)/10], durations[0] > 0
}

// The checker counts every generated example, including the discarded ones.
type ProgramTemplatePropertyEvidence struct {
	Generated          uint64
	Discarded          uint64
	SeededMutantCaught bool
	Regression         string
	Replays            bool
}

// A property with too many discarded cases cannot support a bug fix.
func (self ProgramTemplatePropertyEvidence) accepted(tree map[string]string) bool {
	return self.Generated > 0 && self.Discarded <= (self.Generated-1)/10 && self.SeededMutantCaught &&
		templatePath(self.Regression) && tree[self.Regression] != "" && self.Replays
}

// Independent replay of a minimized input. An unreproducible finding belongs
// in an open thread with its hit count, never in a purported fix.
type ProgramTemplateFuzzEvidence struct {
	Target            string
	Hits              int
	Reproduced        [3]bool
	Regression        string
	Replays           bool
	Cpu               time.Duration
	CoverageFlatSince time.Duration
}

// Return the exact local status and whether a verified fix can be proposed.
func (self ProgramTemplateFuzzEvidence) outcome(tree map[string]string) (string, bool) {
	if self.Target == "" || self.Hits < 0 || self.Cpu <= 0 || self.CoverageFlatSince < 0 || self.CoverageFlatSince > self.Cpu {
		return "fuzz evidence unavailable", false
	}
	if self.Hits == 0 {
		return fmt.Sprintf("%s: %g CPU-minutes, coverage flat since minute %g", self.Target, self.Cpu.Minutes(), self.CoverageFlatSince.Minutes()), false
	}
	count := 0
	for _, reproduced := range self.Reproduced {
		if reproduced {
			count++
		}
	}
	if count != 3 {
		return fmt.Sprintf("Flaky crash in %s: %d of 3, %d hits", self.Target, count, self.Hits), false
	}
	if !templatePath(self.Regression) || tree[self.Regression] == "" || !self.Replays {
		return "missing replayable regression", false
	}
	return fmt.Sprintf("%s: 3 of 3, %d hits", self.Target, self.Hits), true
}

// Keep the per-target and whole-run caps. Never continue past the remaining
// budget just because a target still has coverage to gain.
func templateFuzzBudget(remaining, perTarget time.Duration, pull bool) time.Duration {
	if remaining <= 0 {
		return 0
	}
	if pull {
		perTarget = time.Minute
	} else if perTarget == 0 {
		perTarget = 10 * time.Minute
	}
	return max(time.Duration(0), min(remaining, perTarget, time.Hour))
}

// A sweep needs independent corroboration. Host review still belongs to the
// code owner, and a breaking public API removal becomes deprecation only.
type ProgramTemplateSweepEvidence struct {
	RemovedFlag             bool
	DeprecatedWithNoCallers bool
	OwnerThread             bool
	Referenced              bool
	ExternalEntry           bool
	Public                  bool
	ApiChecked              bool
	Breaking                bool
	BuildPassed             bool
	SecondSweepClean        bool
	Codemod                 bool
	SecondRunUnchanged      bool
	Formatted               bool
}

// A linkname, reflection or exported runtime entry is a use.
func (self ProgramTemplateSweepEvidence) check() error {
	if self.ExternalEntry || self.Referenced || !(self.RemovedFlag || self.DeprecatedWithNoCallers || self.OwnerThread) {
		return fmt.Errorf("leave in place and ask the owner")
	}
	if self.Public && (!self.ApiChecked || self.Breaking) {
		return fmt.Errorf("propose deprecation instead of removal")
	}
	if !self.BuildPassed || !self.SecondSweepClean || self.Codemod && !self.SecondRunUnchanged || !self.Formatted {
		return fmt.Errorf("sweep, formatter or repeat check failed")
	}
	return nil
}

// Tool-specific evidence supplements, but cannot replace, the base suite.
type ProgramTemplateFinishEvidence struct {
	Ci         *ProgramTemplateCiEvidence
	Mutants    []ProgramTemplateMutantTest
	Weekly     bool
	Before     ProgramTemplateMutationScore
	After      ProgramTemplateMutationScore
	Properties []ProgramTemplatePropertyEvidence
	Crashes    []ProgramTemplateFuzzEvidence
	Deletions  []ProgramTemplateSweepEvidence
}

// A template's own completion requirement is mandatory for every fixed item.
func (self ProgramTemplateFinishEvidence) check(id string, tree map[string]string, fixed int) error {
	switch id {
	case "guardrails":
		return nil
	case "ci-gate":
		return self.Ci.check()
	case "mutation":
		if len(self.Mutants) != fixed || self.Weekly && !self.After.keeps(self.Before) {
			return fmt.Errorf("unproved mutation progress")
		}
		for _, test := range self.Mutants {
			if !test.accepted() {
				return fmt.Errorf("mutant test failed its filters")
			}
		}
	case "properties":
		if len(self.Properties)+len(self.Crashes) != fixed {
			return fmt.Errorf("missing regression evidence")
		}
		for _, property := range self.Properties {
			if !property.accepted(tree) {
				return fmt.Errorf("invalid property or missing regression")
			}
		}
		for _, crash := range self.Crashes {
			if message, ok := crash.outcome(tree); !ok {
				return fmt.Errorf("%s", message)
			}
		}
	case "dead-code":
		if len(self.Deletions) != fixed {
			return fmt.Errorf("missing independent evidence for deletion")
		}
		for _, deletion := range self.Deletions {
			if err := deletion.check(); err != nil {
				return err
			}
		}
	default:
		return ErrProgramInvalid
	}
	return nil
}
