//go:build !ios_extension && !sidecar_http

// A file whose write a parse gate refused (§31.9) is on no list of written files, so no check of those finds it missing.
// The step that was to make it stays open, whatever the agent calls it (§35.7).
package sidecar

import (
	"errors"
	"io/fs"
	"strings"
)

// The steps of a first pass still to deliver that are called done though a file of theirs was refused and isn't there, by
// id, and each such file. The gate is a switch of its own, so this doesn't wait for the checks of single steps.
func (self *harnessAgent) refusedSteps() (ids []string, files []string) {
	if len(self.amplifier.unparsed) == 0 || self.spec.continuousProgram {
		return nil, nil
	}
	state := &self.deadline
	state.lock.Lock()
	open := state.current.Revision != 0 && state.scope != nil && state.current.FirstReady.IsZero()
	state.lock.Unlock()
	plan, _ := self.run.work.deadlinePlan()
	if !open || plan == nil {
		return nil, nil
	}
	for _, step := range plan.Steps {
		if step.Pass == AgentWorkLater || step.State != AgentWorkDone {
			continue
		}
		refused := false
		for _, name := range step.Makes {
			// a file that a command made since stands
			if _, held, err := self.workspace.Stat(name); errors.Is(err, fs.ErrNotExist) && self.amplifier.unparsed[held] {
				refused = true
				files = append(files, HarnessSanitizeLine(held))
			}
		}
		if refused {
			ids = append(ids, HarnessSanitizeLine(step.Id))
		}
	}
	return ids, files
}

// Fails the check of a run that ends with such a step, in the words that hold later work back by its name (§35.6).
func (self *harnessAgent) withRefused(checks harnessOutcome) harnessOutcome {
	ids, files := self.refusedSteps()
	if len(ids) == 0 {
		return checks
	}
	failures := []string{"finish the first pass first: " + harnessOpenSteps(ids) + " open"}
	for _, name := range files {
		failures = append(failures, name+" isn't there: its write was refused, since it doesn't parse")
	}
	if checks.status == "failed" {
		failures = append(failures, checks.detail)
	}
	return harnessOutcome{status: "failed", detail: harnessEvidence(self.harness.settings, strings.Join(failures, "\n"))}
}
