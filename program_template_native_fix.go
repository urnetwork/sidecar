//go:build !ios_extension && !sidecar_http

// A run's agent (DESIGN-COMPUTE §41.8, §41.9, §41.29): it works in the run's own checkout in the agents' container, and
// what a commit of the tree it leaves would hold is what the checks then read. The checkout stays between attempts, so an
// agent goes on from its own work, and it is gone with the run. Its commands are root's in the container the checks run
// in, so each attempt ends with all they started, and nothing that stood meanwhile judges its work.
package sidecar

import (
	"context"
	"errors"
	"slices"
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
	tree, err := self.desk.readTreeWithout(ctx, "tree", self.leftBeside())
	var refusal *programTemplateRefusal
	if errors.As(err, &refusal) && !refusal.passing {
		return nil, &templateUnreadWork{reason: refusal.reason}
	}
	return tree, err
}

// Which files of the checkout are not the agent's work: those a commit in the repository would not take, by the base
// commit's own ignore files, so that no edit of one hides a file; and the reports and sessions of the run's checks, which
// an agent that runs them itself leaves. A file it was given is its work whatever a rule says.
func (self *programTemplateNativeRun) leftBeside() func(file string) bool {
	rules := map[string]string{}
	for name, text := range self.texts {
		if entry, ok := self.tree.entries[name]; !ok || entry.CanonMode != EvsGitModeSymlink {
			rules[name] = text
		}
	}
	ignore := newGitIgnoreOf(rules, DefaultGitSettings())
	written := map[string]bool{}
	var patterns []string
	for _, check := range self.access.preview.Checks {
		file, pattern := templateCheckReport(&check)
		if written[file] = true; pattern != "" {
			patterns = append(patterns, pattern)
		}
		for _, command := range check.Setup {
			for _, word := range command[1:] {
				// a session one of the row's commands opens and another reads
				if slices.Contains(check.Command, word) && templatePath(word) {
					written[word] = true
				}
			}
		}
	}
	return func(file string) bool {
		if self.given[file] {
			return false
		}
		if written[file] || slices.ContainsFunc(patterns, func(pattern string) bool { return templateReportMatches(pattern, file) }) {
			return true
		}
		ignored, err := ignore.Ignored(file, false)
		return err == nil && ignored
	}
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
	self.desk, self.given = desk, map[string]bool{}
	for _, files := range []map[string]string{self.texts, tree} {
		for name := range files {
			self.given[name] = true
		}
	}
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
