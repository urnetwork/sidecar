//go:build !ios_extension && !sidecar_http

// A run's agent (DESIGN-COMPUTE §41.8, §41.9, §41.23): it works in the run's own checkout in the agents' container, and
// the tree it leaves is what the checks then read. The checkout stays between attempts, so an agent goes on from its own
// work, and it is gone with the run.
package sidecar

import (
	"context"
	"errors"
)

// Has the approved model fix what the checks found, in the checkout, and answers the whole tree it left. The tree is
// read once the agent has ended its turn, and what it says of its work is only the reply.
func (self *programTemplateNativeRun) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	if self.tree == nil || self.sandbox == nil || self.closed {
		return nil, ErrProgramStandingNotCovered
	}
	if self.agent == nil {
		if err := self.openAgent(ctx, &request); err != nil {
			return nil, err
		}
	}
	err := self.agent.attempt(ctx, &request)
	if left, turns, ok := self.agent.spent(); ok {
		// a call no budget binds holds nothing in the ledger, and spent nothing
		self.usedNanoUsd, self.usedTurns = self.access.start.Approval.RunBudget.Amount-min(left, self.access.start.Approval.RunBudget.Amount), turns
	} else {
		self.usedTurns = turns
	}
	if err != nil {
		return nil, err
	}
	return self.sandbox.readTree(ctx, "tree")
}

// Lays the checkout out in the container, the program's own open branch where the run takes one up, and prepares the
// agent there. Nothing of the model starts before its first attempt.
func (self *programTemplateNativeRun) openAgent(ctx context.Context, request *ProgramTemplateFixRequest) error {
	harness, err := self.native.device.Harness()
	if err != nil || harness.container == nil || harness.container != self.sandbox.container {
		return errors.Join(templateRefusal(nil, "The checks found something to fix, and no agent can work on it in this enclave."), err)
	}
	agent, err := newProgramTemplateAgent(context.WithValue(ctx, programTemplateRunKey{}, self.access), harness, self.sandbox.folder())
	if err != nil {
		return err
	}
	tree := request.Start
	if tree == nil {
		if tree, err = self.files(ctx); err != nil {
			return err
		}
	}
	if err := self.sandbox.writeTree(ctx, "tree", tree, self.tree); err != nil {
		return err
	}
	self.agent = agent
	return nil
}

// Ends the agent before its checkout goes.
func (self *programTemplateNativeRun) Close() error {
	self.agent.close()
	return self.programTemplateNativeGuest.Close()
}
