//go:build !ios_extension && !sidecar_http

// Messages to an agent's inbox in its run (DESIGN-COMPUTE §20.7): what waits is put before the next request the run makes
// anyway. A message never starts a request, so it neither wakes an idle agent nor keeps a finishing one at work.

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
}

// One message as the model reads it.
type harnessInboxMessage struct {
	text string
	// Its text taints the run, and is fenced with its sender.
	untrusted bool
	sender    string
	// The run's journal has it.
	delivered func()
}

// The inbox untaken also is, nil for none.
func harnessInboxOf(untaken HarnessUntaken) harnessInbox {
	inbox, _ := untaken.(harnessInbox)
	return inbox
}

// Puts the waiting messages before the request the run is about to make, none for a run whose taint did not persist. A
// journal that fails ends the run, as for any message.
func (self *harnessAgent) deliverInbox(ctx context.Context, newMessages *[]*HarnessPiMessage) error {
	if self.harness.inbox == nil || self.name == "" || self.run.schedule != nil {
		return nil
	}
	for _, waiting := range self.harness.inbox.next(self) {
		if waiting.untrusted {
			if err := self.run.Taint(ctx, RunTaintUntrustedData); err != nil {
				self.harness.log.Warningf("[harness]the run's taint did not persist, so a message stays in the inbox: %v", err)
				continue
			}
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
