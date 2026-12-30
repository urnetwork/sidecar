//go:build !ios_extension && !sidecar_http

// An agent's changes in a Git repository of the network reach nobody before a push (harness_copies.go), so its run is told of
// it twice: with its first change there, and in the final check, where the changes are still in its workspace alone. The
// check fails once for it, which gives the agent a turn to push or to say why it doesn't. After that turn the check
// itself says what is left, for the person.

package sidecar

import (
	"context"
	"strings"
	"sync"
)

// What a run has been told of its working copies. The zero value is of a run that has none.
type harnessCopiesTold struct {
	stateLock sync.Mutex
	repoIds   map[Id]bool
	isChecked bool
}

// Whether a change is the run's first in repoId's working copy.
func (self *harnessCopiesTold) first(repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.repoIds[repoId] {
		return false
	}
	if self.repoIds == nil {
		self.repoIds = map[Id]bool{}
	}
	self.repoIds[repoId] = true
	return true
}

// Whether a check told of the copies.
func (self *harnessCopiesTold) isTold() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isChecked
}

// Notes that a check told of the copies, and whether one had.
func (self *harnessCopiesTold) checked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	was := self.isChecked
	self.isChecked = true
	return was
}

// What each working copy in a workspace holds that isn't pushed, a line for each that holds any. Set where the bundled git
// is part of the build.
var harnessUnpushedCopies func(ctx context.Context, harness *Harness, workspace *harnessWorkspace) []string

// The final check with what the agent's working copies hold. What is left at the run's end is filed for the person like any
// work that isn't pushed (harness_thread_check.go), and saved as a clone's is once the session ends (thread_workspace.go).
func (self *harnessAgent) withUnpushed(ctx context.Context, checks harnessOutcome) harnessOutcome {
	workspace := self.workspace
	if harnessUnpushedCopies == nil || self.harness.network == nil || workspace == nil || workspace.inContainer() {
		return checks
	}
	lines := harnessUnpushedCopies(ctx, self.harness, workspace)
	if len(lines) == 0 {
		return checks
	}
	text := strings.Join(lines, "\n")
	if self.run.copiesTold.checked() {
		return checks.noting(text)
	}
	return checks.failing(text + "\nOr say in your last message that it isn't pushed, and why.")
}

// The check with a line more for the person.
func (self harnessOutcome) noting(text string) harnessOutcome {
	self.detail = strings.TrimPrefix(self.detail+"\n"+text, "\n")
	return self
}

// The check failed for what text says, in the Harness's own words, before what it failed for already.
func (self harnessOutcome) failing(text string) harnessOutcome {
	if self.status != "failed" {
		self = harnessOutcome{}
	}
	self.status = "failed"
	self.detail = strings.TrimSuffix(text+"\n"+self.detail, "\n")
	self.claims = strings.TrimSuffix(text+"\n"+self.claims, "\n")
	return self
}
