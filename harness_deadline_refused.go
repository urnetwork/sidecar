//go:build !ios_extension && !sidecar_http

// A file whose write a parse gate refused (§31.9) is on no list of written files, so no check of those finds it missing.
// The step that was to make it stays open, whatever the agent calls it (§35.7).
package sidecar

import (
	"errors"
	"io/fs"
	"strings"
)

// The refusals under an agent that stand, in its own run's journal, for the run opened again after a restart. The model's
// context never holds it.
const harnessRefusalEntry = "ur_refused_files"

// By file, the agents under this one whose write of it was refused and has not landed since.
type harnessRefusalRecord struct {
	Files map[string][]Id `json:"files"`
}

// Whether entry is such a record, which stands beside the messages, so no run goes on from it.
func harnessRefusalRecorded(entry *HarnessPiEntry) bool {
	return entry != nil && entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessRefusalEntry
}

// The steps of a first pass still to deliver that are called done though a file of theirs was refused and isn't there, by
// id, and each such file. The gate is a switch of its own, so this doesn't wait for the checks of single steps.
func (self *harnessAgent) refusedSteps() (ids []string, files []string) {
	refused := self.refusedFiles()
	if len(refused) == 0 || self.spec.continuousProgram {
		return nil, nil
	}
	state := &self.deadline
	state.lock.Lock()
	// a later attempt of a template's run needs no new plan, so its plan is the one before it
	open := state.current.Revision != 0 && (state.scope != nil || self.template != nil) && state.current.FirstReady.IsZero()
	state.lock.Unlock()
	plan, _ := self.run.work.deadlinePlan()
	if !open || plan == nil {
		return nil, nil
	}
	for _, step := range plan.Steps {
		if step.Pass == AgentWorkLater || step.State != AgentWorkDone {
			continue
		}
		missing := false
		for _, name := range step.Makes {
			// a file that a command made since stands
			if _, held, err := self.workspace.Stat(name); errors.Is(err, fs.ErrNotExist) && refused[held] {
				missing = true
				files = append(files, HarnessSanitizeLine(held))
			}
		}
		if missing {
			ids = append(ids, HarnessSanitizeLine(step.Id))
		}
	}
	return ids, files
}

// Fails the check of a run that ends with such a step.
func (self *harnessAgent) withRefused(checks harnessOutcome) harnessOutcome {
	failures := self.refusedFailures()
	if len(failures) == 0 {
		return checks
	}
	if checks.status == "failed" {
		failures = append(failures, checks.detail)
	}
	return harnessOutcome{status: "failed", detail: harnessEvidence(self.harness.settings, strings.Join(failures, "\n"))}
}
