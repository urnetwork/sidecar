//go:build !ios_extension && !sidecar_http

// The receipt of an inbox message handed to an agent's open run and not taken yet (DESIGN-COMPUTE §20.7's where agents
// wait row, D-SKILL-8). A run holds a queued message in memory alone, so the taken record waits for the run's journal:
//
//	handed    the watch hands the message once: the receipt stands for it, and Untaken and agent_inbox read it as taken
//	journaled the run's journal has the message: the taken record is written, and a failed write is tried at each pass
//	ended     the run closed before it journaled the message, or ended by itself, as at its last turn or on an error: the
//	          receipt goes, and the message is offered again, to the next run of that name or, once the watch's retry wait
//	          has passed, to this one, within its wake limits
//	stopped   a run a person stopped keeps the message in its queue, as it keeps every wake: it waits for the agent's
//	          next turn, or for its close
//
// A host that dies holding receipts wrote nothing for them, so its next run is offered their messages. One that dies
// between the journal's write and the taken record's is offered that message once more.
//
// On the compute legs. Safe for concurrent use.

package sidecar

// One agent's message.
type agentInboxReceiptKey struct {
	agent   AgentName
	thread  AgentThreadId
	message AgentMessageId
}

// See the file header. A nil receipt is a message no inbox handed on: its methods do nothing.
type agentInboxReceipt struct {
	watch *AgentInboxWatch
	key   agentInboxReceiptKey

	// the delivery took the receipt, so its nil error is not the take. Protected by the client's takenLock
	kept bool
	// the run's journal has the message. Protected by the client's takenLock
	journaled bool
}

// Registers the message as handed on, before its delivery can answer: a run may journal it while Deliver still runs.
func (self *AgentInboxWatch) handReceipt(key agentInboxReceiptKey) *agentInboxReceipt {
	receipt := &agentInboxReceipt{watch: self, key: key}
	self.client.takenLock.Lock()
	defer self.client.takenLock.Unlock()
	if self.client.inboxReceipts == nil {
		self.client.inboxReceipts = map[agentInboxReceiptKey]*agentInboxReceipt{}
	}
	self.client.inboxReceipts[key] = receipt
	return receipt
}

// The receipt of a message a run holds, nil for none.
func (self *AgentsClient) inboxReceipt(key agentInboxReceiptKey) *agentInboxReceipt {
	self.takenLock.Lock()
	defer self.takenLock.Unlock()
	return self.inboxReceipts[key]
}

// Keeps the receipt of the message for the run that queues it, which takes or releases it. Nil where none was made.
func (self *AgentDelivery) keepReceipt() *agentInboxReceipt {
	if self.receipt == nil {
		return nil
	}
	self.receipt.watch.client.takenLock.Lock()
	defer self.receipt.watch.client.takenLock.Unlock()
	self.receipt.kept = true
	return self.receipt
}

// Whether the delivery kept the receipt.
func (self *agentInboxReceipt) isKept() bool {
	self.watch.client.takenLock.Lock()
	defer self.watch.client.takenLock.Unlock()
	return self.kept
}

// The run's journal has the message: it is taken. A record that fails to write is tried again at the next pass.
func (self *agentInboxReceipt) take() {
	if self == nil {
		return
	}
	func() {
		self.watch.client.takenLock.Lock()
		defer self.watch.client.takenLock.Unlock()
		self.journaled = true
	}()
	if err := self.settle(); err != nil {
		self.watch.signal()
	}
}

// Whether a run holds the message and its journal does not have it.
func (self *agentInboxReceipt) isUnheard() bool {
	if self == nil {
		return false
	}
	self.watch.client.takenLock.Lock()
	defer self.watch.client.takenLock.Unlock()
	return !self.journaled
}

// The run ended without the message: it waits in the inbox again. Nothing where the run's journal has it.
func (self *agentInboxReceipt) release() {
	if self == nil {
		return
	}
	self.watch.client.takenLock.Lock()
	defer self.watch.client.takenLock.Unlock()
	if !self.journaled {
		self.dropWithLock()
	}
}

// release, by a run: nothing else would tell the watch that the message waits again, so it reads once more after its
// retry wait. A run that fails at every message then meets the wake limits and not a loop.
func (self *agentInboxReceipt) giveBack() {
	if !self.isUnheard() {
		return
	}
	self.release()
	if self.watch.ctx.Err() == nil {
		self.watch.clock.AfterFunc(self.watch.settings.WatchRetryWait, self.watch.signal)
	}
}

// Writes the taken record of a journaled message, and then drops the receipt. Nothing while the run still holds it.
func (self *agentInboxReceipt) settle() error {
	journaled := func() bool {
		self.watch.client.takenLock.Lock()
		defer self.watch.client.takenLock.Unlock()
		return self.journaled
	}()
	if !journaled {
		return nil
	}
	if err := self.watch.taken.Take(self.key.agent, self.key.thread, self.key.message); err != nil {
		return err
	}
	self.watch.client.takenLock.Lock()
	defer self.watch.client.takenLock.Unlock()
	self.dropWithLock()
	return nil
}

// Forgets the receipt, never a later one of the same message.
func (self *agentInboxReceipt) dropWithLock() {
	if self.watch.client.inboxReceipts[self.key] == self {
		delete(self.watch.client.inboxReceipts, self.key)
	}
}
