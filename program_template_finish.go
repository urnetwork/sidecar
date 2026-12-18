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
type templateCiEvidence struct {
	required      []string
	conclusions   map[string]string
	changedTests  map[string][5]bool
	fastDurations []time.Duration
	fastLimit     time.Duration
	pinsVerified  bool
	frozen        bool
	workflowLint  bool
	coldRun       bool
	weekly        bool
}

// A single aggregate result. This decision never sets branch protection.
func (self *templateCiEvidence) check() error {
	if self == nil || len(self.required) == 0 || !self.pinsVerified || !self.frozen || !self.workflowLint || self.weekly && !self.coldRun {
		return fmt.Errorf("missing frozen workflow or cold run evidence")
	}
	seen := map[string]bool{}
	for _, job := range self.required {
		if job == "" || seen[job] || self.conclusions[job] != "success" {
			return fmt.Errorf("ur-gate: required job %q did not succeed", job)
		}
		seen[job] = true
	}
	for _, id := range slices.Sorted(maps.Keys(self.changedTests)) {
		runs := self.changedTests[id]
		if id == "" || slices.Contains(runs[:], false) {
			return fmt.Errorf("test %s failed the five shuffled runs", id)
		}
	}
	if measured, ok := self.percentile(); !ok || measured >= self.fastLimit {
		return fmt.Errorf("fast loop did not meet its p90 budget")
	}
	return nil
}

// The same ordered sample determines both the gate and its display.
func (self *templateCiEvidence) percentile() (time.Duration, bool) {
	if self == nil || self.fastLimit <= 0 || len(self.fastDurations) == 0 {
		return 0, false
	}
	durations := slices.Clone(self.fastDurations)
	slices.Sort(durations)
	return durations[(len(durations)*9-1)/10], durations[0] > 0
}

// The checker counts every generated example, including the discarded ones.
type templatePropertyEvidence struct {
	generated          uint64
	discarded          uint64
	seededMutantCaught bool
	regression         string
	replays            bool
}

// A property with too many discarded cases cannot support a bug fix.
func (self templatePropertyEvidence) accepted(tree map[string]string) bool {
	return self.generated > 0 && self.discarded <= (self.generated-1)/10 && self.seededMutantCaught &&
		templatePath(self.regression) && tree[self.regression] != "" && self.replays
}

// Independent replay of a minimized input. An unreproducible finding belongs
// in an open thread with its hit count, never in a purported fix.
type templateFuzzEvidence struct {
	target            string
	hits              int
	reproduced        [3]bool
	regression        string
	replays           bool
	cpu               time.Duration
	coverageFlatSince time.Duration
}

// Return the exact local status and whether a verified fix can be proposed.
func (self templateFuzzEvidence) outcome(tree map[string]string) (string, bool) {
	if self.target == "" || self.hits < 0 || self.cpu <= 0 || self.coverageFlatSince < 0 || self.coverageFlatSince > self.cpu {
		return "fuzz evidence unavailable", false
	}
	if self.hits == 0 {
		return fmt.Sprintf("%s: %g CPU-minutes, coverage flat since minute %g", self.target, self.cpu.Minutes(), self.coverageFlatSince.Minutes()), false
	}
	count := 0
	for _, reproduced := range self.reproduced {
		if reproduced {
			count++
		}
	}
	if count != 3 {
		return fmt.Sprintf("Flaky crash in %s: %d of 3, %d hits", self.target, count, self.hits), false
	}
	if !templatePath(self.regression) || tree[self.regression] == "" || !self.replays {
		return "missing replayable regression", false
	}
	return fmt.Sprintf("%s: 3 of 3, %d hits", self.target, self.hits), true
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
type templateSweepEvidence struct {
	removedFlag             bool
	deprecatedWithNoCallers bool
	ownerThread             bool
	referenced              bool
	externalEntry           bool
	public                  bool
	apiChecked              bool
	breaking                bool
	buildPassed             bool
	secondSweepClean        bool
	codemod                 bool
	secondRunUnchanged      bool
	formatted               bool
}

// A linkname, reflection or exported runtime entry is a use.
func (self templateSweepEvidence) check() error {
	if self.externalEntry || self.referenced || !(self.removedFlag || self.deprecatedWithNoCallers || self.ownerThread) {
		return fmt.Errorf("leave in place and ask the owner")
	}
	if self.public && (!self.apiChecked || self.breaking) {
		return fmt.Errorf("propose deprecation instead of removal")
	}
	if !self.buildPassed || !self.secondSweepClean || self.codemod && !self.secondRunUnchanged || !self.formatted {
		return fmt.Errorf("sweep, formatter or repeat check failed")
	}
	return nil
}

// Tool-specific evidence supplements, but cannot replace, the base suite.
type templateFinishEvidence struct {
	ci         *templateCiEvidence
	mutants    []templateMutantTest
	weekly     bool
	before     templateMutationScore
	after      templateMutationScore
	properties []templatePropertyEvidence
	crashes    []templateFuzzEvidence
	deletions  []templateSweepEvidence
}

// A template's own completion requirement is mandatory for every fixed item.
func (self templateFinishEvidence) check(id string, tree map[string]string, fixed int) error {
	switch id {
	case "guardrails":
		return nil
	case "ci-gate":
		return self.ci.check()
	case "mutation":
		if len(self.mutants) != fixed || self.weekly && !self.after.keeps(self.before) {
			return fmt.Errorf("unproved mutation progress")
		}
		for _, test := range self.mutants {
			if !test.accepted() {
				return fmt.Errorf("mutant test failed its filters")
			}
		}
	case "properties":
		if len(self.properties)+len(self.crashes) != fixed {
			return fmt.Errorf("missing regression evidence")
		}
		for _, property := range self.properties {
			if !property.accepted(tree) {
				return fmt.Errorf("invalid property or missing regression")
			}
		}
		for _, crash := range self.crashes {
			if message, ok := crash.outcome(tree); !ok {
				return fmt.Errorf("%s", message)
			}
		}
	case "dead-code":
		if len(self.deletions) != fixed {
			return fmt.Errorf("missing independent evidence for deletion")
		}
		for _, deletion := range self.deletions {
			if err := deletion.check(); err != nil {
				return err
			}
		}
	default:
		return ErrProgramInvalid
	}
	return nil
}
