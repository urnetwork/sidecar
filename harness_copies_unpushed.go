//go:build !ios_extension && !sidecar_http

// An agent's changes in a Git repository of the network reach nobody before a push (harness_copies.go), so its run is told of
// it twice: with its first change there, and in the one look before it ends (harness_run_end.go), where the changes are
// still in its workspace alone. The check of its work says what is left, for the person.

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
	isAtEnd   bool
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
	return self.isAtEnd
}

// Notes that the look before the run's end tells of the copies.
func (self *harnessCopiesTold) told() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isAtEnd = true
}

// What each working copy in a workspace holds that isn't pushed, a line for each that holds any. Set where the bundled git
// is part of the build.
var harnessUnpushedCopies func(ctx context.Context, harness *Harness, workspace *harnessWorkspace) []string

// What the agent's working copies hold that isn't pushed, a line for each.
func (self *harnessAgent) unpushed(ctx context.Context) []string {
	workspace := self.workspace
	if harnessUnpushedCopies == nil || self.harness.network == nil || workspace == nil || workspace.inContainer() {
		return nil
	}
	return harnessUnpushedCopies(ctx, self.harness, workspace)
}

// The final check with what the agent's working copies hold, for the person. The agent itself reads it in the look before
// its run ends (harness_run_end.go). What is left there is filed for the person like any work that isn't pushed
// (harness_thread_check.go), and saved as a clone's is once the session ends (thread_workspace.go).
func (self *harnessAgent) withUnpushed(ctx context.Context, checks harnessOutcome) harnessOutcome {
	if lines := self.unpushed(ctx); len(lines) != 0 {
		return checks.noting(strings.Join(lines, "\n"))
	}
	return checks
}

// The check with a line more for the person.
func (self harnessOutcome) noting(text string) harnessOutcome {
	self.detail = strings.TrimPrefix(self.detail+"\n"+text, "\n")
	return self
}
