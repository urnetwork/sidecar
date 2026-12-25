//go:build !ios_extension && !sidecar_http

// What sends the outbox's messages by itself (DESIGN-COMPUTE §20.7's ids row). A message whose send failed because its
// store did not answer stays in the outbox (agents_outbox.go), and goes out from here: once the authority log stands,
// as after a restart, once another send lands, and after a wait that doubles from SkillSettings.WatchRetryWait to
// OutboxRetryMaxWait while any is left. So its sender is told that it waits (ErrAgentMessageWaiting) and sends it no
// second time, and the outbox never stays full of what nothing would send.
//
// An agent's message that went out from here is remembered for as long (<id>.sent), so that a resumed run which makes
// its call again (§24.7) sends it no second time.
//
// Not sent from here: a message of an attached run (§7.12), which its own host writes again for as long as it still
// says what is so, and one composed longer ago than OutboxWindow, which is dropped, so kind 24's Lookup answers that
// it was not done.
//
// One pass runs at a time, and a message is written by a send or by a pass, never by both.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// A send whose message is kept and goes out later by itself; it wraps why it did not go out now.
var ErrAgentMessageWaiting = errors.New("agents: the message waits on this device and goes out by itself once it can, so don't send it again")

// The state of the passes. Protected by AgentsClient.stateLock.
type agentsOutboxPasses struct {
	// nil until the outbox is started; canceled once the client is closed
	ctx    context.Context
	cancel context.CancelFunc
	// a pass runs; another is asked for meanwhile; a send left a message meanwhile
	running, again, left bool
	// the wait before the next pass
	wait time.Duration
	// stops the next pass's timer, nil for none
	stop func() bool
	// the messages being written now, each closed once it is not
	writing map[AgentMessageId]chan struct{}
}

// Starts the outbox of every Sidecar of a compute leg once its authority log stands.
func init() {
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry != nil || sidecar.ctx == nil {
			return
		}
		if client, err := sidecar.AgentsClient(); err == nil {
			client.startOutbox(sidecar.ctx)
		}
	})
}

// Sends what waits, and goes on doing so until ctx ends or the client is closed.
func (self *AgentsClient) startOutbox(ctx context.Context) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.passes.ctx == nil {
			self.passes.ctx, self.passes.cancel = context.WithCancel(ctx)
		}
	}()
	self.passOutbox()
}

// Sends nothing more by itself.
func (self *AgentsClient) closeOutbox() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	passes := &self.passes
	if passes.ctx == nil {
		ctx, cancel := context.WithCancel(context.Background())
		passes.ctx, passes.cancel = ctx, cancel
	}
	passes.cancel()
	if passes.stop != nil {
		passes.stop()
		passes.stop = nil
	}
}

// Runs a pass off the caller's goroutine; a call during a pass has it run once more.
func (self *AgentsClient) passOutbox() {
	ctx := func() context.Context {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		passes := &self.passes
		if passes.ctx == nil || passes.ctx.Err() != nil {
			return nil
		}
		if passes.running {
			passes.again = true
			return nil
		}
		if passes.stop != nil {
			passes.stop()
			passes.stop = nil
		}
		passes.running = true
		return passes.ctx
	}()
	if ctx == nil {
		return
	}
	go func() {
		for {
			_, err := self.FlushOutbox(ctx)
			if !self.passedOutbox(err != nil) {
				return
			}
		}
	}()
}

// Ends a pass that left a message or none: true to run another at once.
func (self *AgentsClient) passedOutbox(left bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	passes := &self.passes
	left = left || passes.left
	passes.left = false
	if passes.ctx.Err() == nil && passes.again {
		passes.again, passes.wait = false, 0
		return true
	}
	passes.running, passes.again = false, false
	if !left {
		passes.wait = 0
		return false
	}
	self.timeOutboxWithLock()
	return false
}

// Times the next pass.
func (self *AgentsClient) timeOutboxWithLock() {
	passes := &self.passes
	if passes.ctx.Err() != nil || passes.stop != nil {
		return
	}
	passes.wait = min(max(2*passes.wait, self.settings.WatchRetryWait), self.settings.OutboxRetryMaxWait)
	passes.stop = self.clock.AfterFunc(passes.wait, self.passOutbox)
}

// A send left its message in the outbox. Whether it goes out from there by itself, which its sender is told.
func (self *AgentsClient) leftInOutbox(message *AgentMessage) bool {
	if message.Kind == AgentMessageKindRun {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	passes := &self.passes
	if passes.ctx == nil || passes.ctx.Err() != nil {
		return false
	}
	if passes.running {
		passes.left = true
	} else {
		self.timeOutboxWithLock()
	}
	return true
}

// A send landed, so its store answers again: what waits for a timer goes now.
func (self *AgentsClient) sentPastOutbox() {
	waits := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.passes.stop != nil
	}()
	if waits {
		self.passOutbox()
	}
}

// Takes id's message for one writer, waiting for one that has it where wait says so. Nil where it is not to be had.
func (self *AgentsClient) takeMessage(ctx context.Context, id AgentMessageId, wait bool) (release func()) {
	for {
		mine := make(chan struct{})
		theirs := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if standing := self.passes.writing[id]; standing != nil {
				return standing
			}
			if self.passes.writing == nil {
				self.passes.writing = map[AgentMessageId]chan struct{}{}
			}
			self.passes.writing[id] = mine
			return nil
		}()
		if theirs == nil {
			return func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				delete(self.passes.writing, id)
				close(mine)
			}
		}
		if !wait {
			return nil
		}
		select {
		case <-theirs:
		case <-ctx.Done():
			return nil
		}
	}
}

// Writes every message the outbox still holds, the oldest first, as a restart's first act: each lands once, a lost
// answer's included, and leaves the outbox. Answers the messages that landed; one that fails stays for the next flush,
// whose cause is answered. See the file header for what is not sent.
func (self *AgentsClient) FlushOutbox(ctx context.Context) ([]*AgentMessage, error) {
	if err := self.dropOldSent(); err != nil {
		return nil, err
	}
	waiting, err := self.outboxList()
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(waiting, func(a, b *agentsOutboxMessage) int { return a.message.Created.Compare(b.message.Created) })
	landed := []*AgentMessage{}
	var firstErr error
	for _, listed := range waiting {
		if err := ctx.Err(); err != nil {
			return landed, errors.Join(firstErr, err)
		}
		sent, err := self.flushMessage(ctx, listed.message.Id)
		if firstErr == nil {
			firstErr = err
		}
		if sent {
			landed = append(landed, listed.message)
		}
	}
	return landed, firstErr
}

// Writes the message of that id if the outbox still holds it and no send writes it now, which then sees to it itself.
func (self *AgentsClient) flushMessage(ctx context.Context, id AgentMessageId) (bool, error) {
	release := self.takeMessage(ctx, id, false)
	if release == nil {
		return false, nil
	}
	defer release()
	entry, err := self.outboxRead(id)
	if err != nil || entry == nil {
		return false, err
	}
	if self.settings.OutboxWindow <= self.clock.Now().Sub(entry.message.Created) {
		return false, self.outboxRemove(id)
	}
	if entry.message.Kind == AgentMessageKindRun {
		return false, nil
	}
	repo := self.args.Repo(entry.repoId)
	if repo == nil {
		return false, ErrAgentsUnavailable
	}
	if entry.depositRepoId != (Id{}) {
		// deposited again: a second deposit of the same bytes settles as landed at the recipient's ingest
		if err := self.depositMessage(ctx, entry.depositRepoId, entry.data); err != nil {
			if agentsWriteRefused(err) {
				return false, self.outboxRemove(id)
			}
			return false, err
		}
		if err := self.outboxDeposited(entry.repoId, entry.message, entry.data, entry.agentId, entry.tainted); err != nil {
			return false, err
		}
	}
	if _, err := self.landMessage(ctx, entry.repoId, repo, entry.message, entry.data, entry.agentId, entry.tainted); err != nil {
		if entry, readErr := self.outboxRead(id); readErr == nil && entry == nil {
			// refused for good, or its id is another message's: nothing waits
			return false, nil
		}
		return false, err
	}
	if entry.agentId != nil {
		return true, self.outboxWrite(id.String()+agentsOutboxSentSuffix, entry.repoId, Id{}, entry.data, entry.agentId, entry.tainted)
	}
	return true, nil
}

// Whether err is a store's own no to a write: the writer may not write there, or its quota is used up. Nothing was
// written and nothing waits, so its sender hears it and decides.
func agentsWriteRefused(err error) bool {
	refusal, ok := EvsErrorOf(err)
	return ok && !refusal.OutcomeUnknown && !refusal.RefusesNothing() &&
		(refusal.Status == http.StatusForbidden || refusal.Status == http.StatusPaymentRequired)
}

// Whether first is message as an earlier try of the same call composed it: a resumed run repeats its call (§24.7),
// composing the message anew at a later time and, in a thread, behind itself. Only this sidecar's own version under the
// verified agent and taint of this send stands for it, and all else it says must agree. message then is as it went out.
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

// The outbox's entry at name, where it is this same call's message composed before: a resumed run repeats its call,
// whose first message may still wait here, or have gone out from here meanwhile. message then is that one. Nil for none.
func (self *AgentsClient) outboxStanding(prepared *agentPreparedSend, suffix string) *agentsOutboxMessage {
	message := prepared.message
	if prepared.agentId == nil || prepared.teamOpening || message.Kind == AgentMessageKindRun || len(message.Effect) != 0 {
		return nil
	}
	store, err := self.outbox()
	if err != nil {
		return nil
	}
	entry, err := self.outboxEntry(store, message.Id.String()+suffix)
	if err != nil || entry == nil || entry.repoId != prepared.repoId || entry.agentId == nil || *entry.agentId != *prepared.agentId ||
		entry.tainted != prepared.tainted || !self.takeStanding(entry.data, message) {
		return nil
	}
	return entry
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
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name, agentsOutboxSentSuffix) {
			continue
		}
		sent, err := self.outboxEntry(store, entry.Name)
		if err != nil {
			return err
		}
		if sent == nil || self.settings.OutboxWindow <= self.clock.Now().Sub(sent.message.Created) {
			if err := store.Remove(entry.Name); err != nil {
				return err
			}
		}
	}
	return nil
}
