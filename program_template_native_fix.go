//go:build !ios_extension && !sidecar_http

// A run's agent (DESIGN-COMPUTE §41.8, §41.9, §41.29): it works in the run's own checkout in the agents' container, and
// the tree it leaves is what the checks then read. The checkout stays between attempts, so an agent goes on from its own
// work, and it is gone with the run. Its commands are root's in the container the checks run in, so each attempt ends with
// all they started, and nothing that stood meanwhile judges its work.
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
	self.measure()
	if err != nil {
		return nil, err
	}
	if err := self.renew(ctx); err != nil {
		return nil, err
	}
	return self.desk.readTree(ctx, "tree")
}

// Reads what the run's agent and its reviewer have spent.
func (self *programTemplateNativeRun) measure() {
	left, turns, ok := self.agent.spent()
	self.usedTurns = turns
	if budget := self.access.start.Approval.RunBudget.Amount; ok {
		// a call no budget binds holds nothing in the ledger, and spent nothing
		self.usedNanoUsd = budget - min(left, budget)
	}
}

// Lays the checkout out in the container, the program's own open branch where the run takes one up, and prepares the
// agent there. Nothing of the model starts before its first attempt.
func (self *programTemplateNativeRun) openAgent(ctx context.Context, request *ProgramTemplateFixRequest) error {
	harness, err := self.native.device.Harness()
	if err != nil || harness.container == nil || harness.container != self.sandbox.container {
		return errors.Join(templateRefusal(nil, "The checks found something to fix, and no agent can work on it in this enclave."), err)
	}
	desk := newProgramTemplateSandbox(self.sandbox.container, self.sandbox.clock, self.sandbox.settings, self.sandbox.searchPath)
	agent, err := newProgramTemplateAgent(context.WithValue(ctx, programTemplateRunKey{}, self.access), harness, desk.folder())
	if err != nil {
		return err
	}
	tree := request.Start
	if tree == nil {
		if tree, err = self.files(ctx); err != nil {
			return err
		}
	}
	return self.seatAgent(ctx, agent, desk, tree)
}

// Lays the tree the agent starts from in the directory of its own.
func (self *programTemplateNativeRun) seatAgent(ctx context.Context, agent *programTemplateAgent, desk *programTemplateSandbox, tree map[string]string) error {
	self.desk = desk
	if err := desk.writeTree(ctx, "tree", tree, self.tree); err != nil {
		return err
	}
	self.agent, self.attempted = agent, true
	return nil
}

// Ends the agent before its checkout goes.
func (self *programTemplateNativeRun) Close() error {
	self.agent.close()
	var err error
	if self.desk != nil {
		err = self.desk.Close()
	}
	return errors.Join(err, self.programTemplateNativeGuest.Close())
}
