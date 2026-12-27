//go:build !ios_extension && !sidecar_http

// A resumed run's call made again (DESIGN-COMPUTE §20.7's ids row, §24.7): the run repeats a call whose answer it never
// had, which composes the message anew at a later time and, where it opens a thread, for another one. The message is the
// first one still, wherever that is:
//
//	waiting   it stands in the outbox, <id>.json, and goes from there as it was composed (outboxRepeated)
//	sent      it went out by itself since, and its call never learned that: the flush keeps <id>.sent from before it
//	          writes the message, for as long as OutboxWindow, and one with no <id>.json beside it is sent
//	landed    it stands in its thread, as a reply made again finds it (sameCall)
//
// Only a verified agent's message with a call's id is matched so. A person's has a new id each time, and kind 24's is its
// use's, which the gate runs once.

package sidecar

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
)

// The suffix of what is kept of a message that the outbox sends by itself.
const agentsOutboxSentSuffix = ".sent"

// A store's own no to a message that no earlier try may have written: nothing was written.
var errAgentMessageRefused = errors.New("agents: the store refused the message")

// Whether err is a store's own no to a write: the writer may not write there, or its quota is used up. Nothing was
// written, so its sender hears it and decides.
func agentsWriteRefused(err error) bool {
	refusal, ok := EvsErrorOf(err)
	return ok && !refusal.OutcomeUnknown && (refusal.Status == http.StatusForbidden || refusal.Status == http.StatusPaymentRequired)
}

// Whether first is message as an earlier try of the same call composed it: this sidecar's own version under the verified
// agent and taint of this send, which says all else that message does. message then is as it went out.
func (self *AgentsClient) sameCall(first *agentMessageFirst, message *AgentMessage, agentId *Id, tainted bool) bool {
	provenance := first.provenance
	if agentId == nil || provenance == nil || provenance.Refused || provenance.Imported || provenance.State != EvsProvenanceVerified ||
		provenance.AgentId == nil || *provenance.AgentId != *agentId || provenance.Tainted != tainted {
		return false
	}
	return self.takeStanding(first.data, message)
}

// Makes message what data says where the two say the same and were only composed at two times: with another time and
// number, and where each opens a thread, another thread.
func (self *AgentsClient) takeStanding(data []byte, message *AgentMessage) bool {
	standing, err := ParseAgentMessage(data, self.settings)
	if err != nil || message.Seq < standing.Seq {
		return false
	}
	candidate := *message
	if message.Seq == 1 {
		candidate.Thread = standing.Thread
	}
	candidate.Created, candidate.Seq = standing.Created, standing.Seq
	expected, err := EncodeAgentMessage(&candidate, self.settings)
	if err != nil || !bytes.Equal(expected, data) {
		return false
	}
	message.Thread, message.Created, message.Seq = candidate.Thread, candidate.Created, candidate.Seq
	return true
}

// Whether the outbox knows a message by its call: see the file header.
func agentsOutboxRepeats(message *AgentMessage, agentId *Id) bool {
	return agentId != nil && message.Kind != AgentMessageKindRun && message.Kind != AgentMessageKindSupport && len(message.Effect) == 0
}

// The message of prepared's call where an earlier try of it stands: waiting in the outbox, or, true, sent from there.
// prepared's message then is that one.
func (self *AgentsClient) outboxRepeated(prepared *agentPreparedSend) (*agentsOutboxMessage, bool) {
	message := prepared.message
	if prepared.teamOpening || !agentsOutboxRepeats(message, prepared.agentId) {
		return nil, false
	}
	store, err := self.outbox()
	if err != nil {
		return nil, false
	}
	standing := func(suffix string) *agentsOutboxMessage {
		entry, err := self.outboxEntry(store, message.Id.String()+suffix)
		if err != nil || entry == nil || entry.repoId != prepared.repoId || entry.agentId == nil || *entry.agentId != *prepared.agentId ||
			entry.tainted != prepared.tainted || !self.takeStanding(entry.data, message) {
			return nil
		}
		return entry
	}
	if waiting := standing(agentsOutboxFileSuffix); waiting != nil {
		return waiting, false
	}
	return nil, standing(agentsOutboxSentSuffix) != nil
}

// Keeps what the outbox is about to send of entry, once: a host that ends as the message lands knows it by this.
func (self *AgentsClient) outboxSending(entry *agentsOutboxMessage) error {
	if !agentsOutboxRepeats(entry.message, entry.agentId) {
		return nil
	}
	store, err := self.outbox()
	if err != nil {
		return err
	}
	name := entry.message.Id.String() + agentsOutboxSentSuffix
	if sent, err := self.outboxEntry(store, name); err != nil || sent != nil && bytes.Equal(sent.data, entry.data) {
		return err
	}
	return self.outboxWrite(store, name, entry.repoId, Id{}, entry.data, entry.agentId, entry.tainted)
}

// Drops an entry that will not be sent, and what says that it was.
func (self *AgentsClient) outboxGiveUp(entry *agentsOutboxMessage) error {
	if agentsOutboxRepeats(entry.message, entry.agentId) {
		if err := self.outboxDrop(entry.message.Id.String() + agentsOutboxSentSuffix); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return err
		}
	}
	return self.outboxDrop(entry.name)
}

// Whether a message waited, or was kept as sent, for all of OutboxWindow.
func (self *AgentsClient) isOutboxPast(message *AgentMessage) bool {
	return self.settings.OutboxWindow <= self.clock.Now().Sub(message.Created)
}

// Drops what was kept of the messages sent from here once their calls are too old to be made again.
func (self *AgentsClient) dropOldSent() error {
	store, err := self.outbox()
	if err != nil {
		return err
	}
	entries, err := store.List("")
	if err != nil {
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name, agentsOutboxSentSuffix) {
			continue
		}
		sent, err := self.outboxEntry(store, entry.Name)
		if err == nil && (sent == nil || self.isOutboxPast(sent.message)) {
			err = store.Remove(entry.Name)
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
