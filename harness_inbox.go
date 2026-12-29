//go:build !ios_extension && !sidecar_http

// Messages to an agent's inbox in its run (DESIGN-COMPUTE §20.7): what waits is put before the next request the run makes
// anyway, and goes to a driven harness with the run's next message to it (harness_driven.go). Only the person's own
// message to the agent by its name starts a run where it is idle (owner decision 1477, startInboxRun). No other wakes an
// idle agent or keeps a finishing one at work.

package sidecar

import (
	"context"
)

// The inbox's side of it: SKILL's delivery, found on HarnessArgs.Untaken. Safe for concurrent use, and none of it waits
// for the network.
type harnessInbox interface {
	// What waits for agent's next request, in order. Each is offered until its delivered was called.
	next(agent *harnessAgent) []*harnessInboxMessage
	// A person wrote to agent.
	personInput(agent *harnessAgent)
	// Starts a turn of agent, which became idle, where the person wrote to it meanwhile and no turn has read it.
	startTurn(agent *harnessAgent)
}

// One message as the model reads it.
type harnessInboxMessage struct {
	// Which one it is, the same each time it is offered.
	key  agentInboxReceiptKey
	text string
	// Its text taints the run, and is fenced with its sender.
	untrusted bool
	sender    string
	// Takes it: the run's journal has it, and so has the harness of an agent that runs in its own.
	delivered func()
}

// The inbox untaken also is, nil for none.
func harnessInboxOf(untaken HarnessUntaken) harnessInbox {
	inbox, _ := untaken.(harnessInbox)
	return inbox
}

// Whether agents' messages reach this agent's run: it has a name, and no schedule directs it.
func (self *harnessAgent) hearsInbox() bool {
	return self.harness.inbox != nil && self.name != "" && self.run != nil && self.run.schedule == nil
}

// Starts a run on the person's own message where the agent is idle, and answers whether it did. Nothing starts where the
// agent was stopped, is paused or has ended, or where another device has its session. claim takes the message for this
// run, under the lock that starts it, so that no two runs start on one message.
//
// The run is a prompt's in everything that bounds it: its budgets, checks, work slot and plan. Its text comes from the
// agent's own run and not from the person's input path, so it is journaled as no prompt of theirs and approves nothing.
func (self *harnessAgent) startInboxRun(message *harnessInboxMessage, claim func() bool) bool {
	if message.untrusted || !self.hearsInbox() {
		return false
	}
	runCtx, input := func() (context.Context, *harnessInput) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.running || self.paused != nil || self.stopped || self.failedDelivery != nil || !self.lease.admitsWork() || !claim() {
			return nil, nil
		}
		runCtx, err := self.startRunWithLock()
		if err != nil {
			return nil, nil
		}
		return runCtx, &harnessInput{text: message.text, origin: HarnessRunOrigin(self.run.Id(), self.id, false), waiting: message}
	}()
	if input == nil {
		return false
	}
	go self.runPrompt(runCtx, input)
	return true
}

// Puts the waiting messages before the request the run is about to make, none for a run whose taint did not persist. A
// journal that fails ends the run, as for any message.
func (self *harnessAgent) deliverInbox(ctx context.Context, newMessages *[]*HarnessPiMessage) error {
	if !self.hearsInbox() {
		return nil
	}
	for _, waiting := range self.harness.inbox.next(self) {
		if !self.admitsInbox(ctx, waiting) {
			continue
		}
		message := self.userMessage(&harnessInput{text: waiting.text})
		if _, err := self.journalMessage(ctx, message, waiting.untrusted, waiting.sender); err != nil {
			return err
		}
		waiting.delivered()
		self.emitDeliveredMessage(message, newMessages)
	}
	return nil
}

// Whether the run may read waiting: what isn't trusted taints it first, and waits on where that did not persist. Its text
// is one of the inputs that the automatic check reads (§27.6).
func (self *harnessAgent) admitsInbox(ctx context.Context, waiting *harnessInboxMessage) bool {
	if !waiting.untrusted {
		return true
	}
	if err := self.run.taintReading(ctx, waiting.text); err != nil {
		self.harness.log.Warningf("[harness]the run's taint did not persist, so a message stays in the inbox: %v", err)
		return false
	}
	return true
}
