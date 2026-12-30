//go:build !ios_extension && !sidecar_http

// Messages to an agent's inbox in its run (DESIGN-COMPUTE §20.7): what waits is put before the next request the run makes
// anyway, and goes to a driven harness with the run's next message to it (harness_driven.go). Only the person's own
// message to the agent by its name (owner decision 1477), what a run they started asks of it for them with agent_prompt
// (CO-23) and an agent_prompt that they approved on its card (agents_prompt_approved.go) start a run where it is idle
// (startInboxRun). No other wakes an idle agent or keeps a finishing one at work.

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
	// Starts a turn of agent, which became idle, where the person or a run of theirs for them wrote to it meanwhile and no
	// turn has read it.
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
	// The person approved this very text on its card, so it may start a run, tainted from its start.
	approved bool
	// What the Harness itself says of the message, journaled before it and outside its fence; "" for nothing.
	note string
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
	return self.harness.inbox != nil && self.cardName() != "" && self.run != nil && self.run.schedule == nil && !self.run.awaitsCard()
}

// Starts a run on the person's own message, or a prompt for them or that they approved, where the agent is idle, and
// answers whether it did.
// Nothing starts where the agent was stopped, is paused or has ended, or where another device has its session. claim takes
// the message for this run, under the lock that starts it, so that no two runs start on one message.
//
// The run is a prompt's in everything that bounds it: its budgets, checks, work slot and plan. Its text comes from the
// agent's own run and not from the person's input path, so it is journaled as no prompt of theirs and approves nothing.
//
// A prompt that the person approved comes of a run that read what nobody vouches for: it taints this run before the run
// starts, and is fenced as such a prompt's text is anywhere. An agent that can't start now isn't tainted for it.
func (self *harnessAgent) startInboxRun(message *harnessInboxMessage, claim func() bool) bool {
	if message.untrusted && !message.approved || !self.hearsInbox() {
		return false
	}
	origin := HarnessRunOrigin(self.run.Id(), self.id, message.untrusted)
	if message.untrusted {
		idle := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.startsInboxRunWithLock()
		}()
		if !idle {
			return false
		}
		origin.Sender = message.sender
		if err := self.admit(self.lifeCtx, origin, message.text, nil); err != nil {
			self.harness.log.Warningf("[harness]a prompt that the person approved starts no turn: %v", err)
			return false
		}
	}
	runCtx, input := func() (context.Context, *harnessInput) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.startsInboxRunWithLock() || !claim() {
			return nil, nil
		}
		runCtx, err := self.startRunWithLock()
		if err != nil {
			return nil, nil
		}
		return runCtx, &harnessInput{text: message.text, origin: origin, waiting: message}
	}()
	if input == nil {
		return false
	}
	go self.runPrompt(runCtx, input)
	return true
}

// Whether a message may start a run of the agent now, with stateLock held: it is idle, and was neither stopped nor paused.
func (self *harnessAgent) startsInboxRunWithLock() bool {
	return !self.closed && !self.running && self.paused == nil && !self.stopped && self.failedDelivery == nil && self.lease.admitsWork()
}

// Journals what the Harness itself says of a message before the message, "" for nothing. Without its note a message is
// read as any other untrusted one, so a note that doesn't journal ends nothing.
func (self *harnessAgent) deliverInboxNote(ctx context.Context, note string, newMessages *[]*HarnessPiMessage) bool {
	if note == "" {
		return false
	}
	message := self.userMessage(&harnessInput{text: note})
	if _, err := self.journalMessage(ctx, message, false, ""); err != nil {
		self.harness.log.Warningf("[harness]what is known of an inbox message was not journaled, so the message goes without it: %v", err)
		return false
	}
	self.emitDeliveredMessage(message, newMessages)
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
		self.deliverInboxNote(ctx, waiting.note, newMessages)
		message := self.userMessage(&harnessInput{text: waiting.text})
		if _, err := self.journalMessage(ctx, message, waiting.untrusted, waiting.sender); err != nil {
			return err
		}
		waiting.delivered()
		self.emitDeliveredMessage(message, newMessages)
	}
	return nil
}

// Whether the run may read waiting: what isn't trusted taints it first, and waits on where that did not persist. It is one
// of the inputs that the automatic check reads (§27.6), as the model reads it: a read that the check never saw ends the
// run's automatic approvals.
func (self *harnessAgent) admitsInbox(ctx context.Context, waiting *harnessInboxMessage) bool {
	if !waiting.untrusted {
		return true
	}
	if err := self.run.taintReading(ctx, self.run.Untrusted(waiting.sender, waiting.text)); err != nil {
		self.harness.log.Warningf("[harness]the run's taint did not persist, so a message stays in the inbox: %v", err)
		return false
	}
	return true
}
