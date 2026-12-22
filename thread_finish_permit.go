//go:build !ios_extension && !sidecar_http

// Q-THR-3. The host holds a short-lived permit only while executing a reviewed step. It can suppress one
// prompt per exact command in the authenticated session. It grants no authority to start or choose a run.
package sidecar

import (
	"context"
	"slices"
	"sync"
)

// Supplied only by the trusted executor to a hook that authenticates the session and working directory.
// A shell string is never an argv. A denied command follows the harness's ordinary prompt path.
type ThreadFinishPermit struct {
	stateLock  sync.Mutex
	ctx        context.Context
	run        Id
	session    string
	repository string
	commands   [][]string
}

// A missing session or a malformed run has no hook authority. The host must authenticate the branch and
// content again before submitting these literal vectors through the session.
func newThreadFinishPermit(ctx context.Context, step ThreadFinishStep, commands [][]string) *ThreadFinishPermit {
	run, err := threadReviewParseId(step.Run)
	if err != nil || step.Session == "" || len(commands) == 0 {
		return nil
	}
	permit := &ThreadFinishPermit{ctx: ctx, run: run, session: step.Session, repository: step.Repository}
	for _, command := range commands {
		permit.commands = append(permit.commands, slices.Clone(command))
	}
	return permit
}

// Consult only after verifying the session's origin, run, repository identity and literal argument vector.
func (self *ThreadFinishPermit) Allow(run Id, session string, repository string, argv []string) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx == nil || self.ctx.Err() != nil || self.run != run || self.session != session || self.repository != repository ||
		len(self.commands) == 0 || !slices.Equal(self.commands[0], argv) {
		return false
	}
	self.commands = self.commands[1:]
	return true
}

// Invalidate unused commands before returning to the next stage, including on a failed check or cancellation.
func (self *ThreadFinishPermit) close() {
	if self != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.commands = nil
	}
}
