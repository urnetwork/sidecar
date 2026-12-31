//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Delivery is a handoff to one verified local session. A queue slot,
// sealed record and thread receipt all precede the handoff. Nothing in
// the requested prompt can choose a transport or permission response.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// The active attachment owns the reservation, not the requester's
// display name or session label.
type attachedReservation struct {
	opening *AgentMessageRead
	// The program the run is work of, zero for none.
	program Id
	key     string
	started bool
	queued  bool
	last    time.Time
	handled map[AgentMessageId]bool
	// The session showed a permission prompt since its last tool call ended.
	prompted bool
	// That tool call has ended, and the asking device is still to be told so.
	resumed bool
	// The run starts, or runs, in a session of its own (§34.11), and why.
	extra *attachedNewSession
	// How the run ended, until its thread says so, and the id of the message that
	// says it, one however often it is tried. The first end is the run's.
	ending   *AgentAttachedRun
	endingId AgentMessageId
	// Since when the run's thread does not verify, zero while it does (reread).
	staleAt time.Time
}

// Whether the run is the open session's own turn. One that ended is not, though
// its thread is still to say how, so no later turn answers for it.
func (self *attachedReservation) inSession() bool {
	return self.started && self.extra == nil && self.ending == nil
}

// What the adapter receives after the request was admitted. Text is
// untrusted Markdown for the harness, never an executable command.
type AttachedDelivery struct {
	Thread     AgentThreadId
	Op         string
	Model      string
	Effort     string
	Text       string
	Mode       string
	ReadOnly   bool
	NewSession bool
}

// One local device owns one queue under the daemon. A network must be
// attached before it can dispatch. Replacing a queue would lose receipts.
func (self *AttachedHarnessHost) BindQueue(queue *HarnessSessionQueue) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if queue == nil || self.queue != nil && self.queue != queue {
		return errAttachedSession
	}
	self.queue = queue
	return nil
}

// Device-local queue identity. Equal aliases in different networks never
// share a queue position or a receipt.
func (self *attachedHostSession) key() string {
	return self.relay.queueKey(self.session.Session)
}

// The queue identity of one of the relay's sessions.
func (self *AttachedHarnessRelay) queueKey(session string) string {
	return self.NetworkId.String() + "/" + self.Binary + "/" + session
}

// Whether queue has a task for one of the relay's sessions, waiting or
// running. The host's lock, held across the network, is not taken, so a hook
// can be answered at once.
func (self *AttachedHarnessRelay) HasTask(queue *HarnessSessionQueue, session string) bool {
	return queue != nil && queue.Holds(self.queueKey(session))
}

// The task that runs in one of the relay's sessions, zero for none, read as
// HasTask is.
func (self *AttachedHarnessRelay) RunningTask(queue *HarnessSessionQueue, session string) AgentThreadId {
	if queue == nil {
		return AgentThreadId{}
	}
	return AgentThreadId(queue.Running(self.queueKey(session)))
}

// Release before forgetting a relay. No replacement or automatic replay
// is possible after an interrupted transfer.
func (self *AttachedHarnessHost) release(session *attachedHostSession, id AgentThreadId) {
	held := session.tasks[id]
	if held == nil {
		return
	}
	if held.started {
		self.queue.Finish(Id(id))
	} else {
		self.queue.Withdraw(Id(id))
	}
	if held.extra != nil {
		held.extra.close()
		// a session its person opens again later is theirs, as any is
		delete(self.ownSessions, held.extra.name)
	}
	delete(session.tasks, id)
	session.session.Queued = session.waiting()
}

// The offer reports only requests that have not crossed Take.
func (self *attachedHostSession) waiting() int {
	count := 0
	for _, reservation := range self.tasks {
		if reservation.queued && !reservation.started {
			count++
		}
	}
	return count
}

// Retiring the local instance invalidates every in-memory adapter callback.
func (self *AttachedHarnessHost) forget(name string) {
	session := self.sessions[name]
	if session == nil {
		return
	}
	// Whoever notices first that the session is over ends what it held, whatever
	// ended it: its harness gone, its claim lost, a policy that cannot be read or
	// a transport that failed.
	held := self.leaveTasks(session)
	self.forgetFinish(name)
	delete(self.sessions, name)
	self.unoffer(name)
	if session.claim != nil {
		session.claim.lease.release()
	}
	if held {
		self.tellLeft(context.Background())
	}
}

// A host can answer only its own authenticated agent's direct thread.
// A stale thread read cannot produce an acknowledgement for a new task.
func (self *attachedVault) reply(ctx context.Context, card *attachedCard, response *AgentAttachedRun, id AgentMessageId) (*AgentSendResult, error) {
	if !response.valid(self.agents.settings) {
		return nil, errAttachedStale
	}
	prepared, err := self.prepareReply(ctx, card)
	if err != nil {
		return nil, err
	}
	if id == (AgentMessageId{}) {
		id, err = NewAgentMessageId()
		if err != nil {
			return nil, err
		}
	}
	prepared.message.Run = response
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return self.agents.landPrepared(ctx, prepared, id)
}

// The run's next message to its asker, before it says anything. It only reads.
func (self *attachedVault) prepareReply(ctx context.Context, card *attachedCard) (*agentPreparedSend, error) {
	if card == nil || card.finished() || card.hostId != self.place.sidecarId {
		return nil, errAttachedStale
	}
	opening := card.opening
	msg := opening.Message
	to := msg.From.Name
	if msg.From.Person {
		to, _ = self.person(ctx)
	}
	args := &AgentSendArgs{From: msg.To.Name, To: to, Thread: msg.Thread, ThreadRepoId: opening.RepoId, Tainted: opening.attachedTaint}
	prepared, err := self.agents.prepareSend(ctx, args, false, AgentMessageKindRun)
	if err != nil {
		return nil, err
	}
	if prepared.place.memberId != self.place.memberId || prepared.place.sidecarId != self.place.sidecarId ||
		prepared.crossMember() || prepared.message.To == nil || prepared.message.To.Name != to ||
		prepared.message.To.MemberId != self.place.memberId || prepared.message.From.Name != msg.To.Name ||
		prepared.message.From.RepoId != opening.RepoId || prepared.message.Seq != card.latest+1 {
		return nil, errAttachedStale
	}
	return prepared, nil
}

// All dispatches, including a queued turn, recheck the device, model,
// effort, release path, recipient, assurance and disclosure.
func (self *AttachedHarnessHost) checkTask(ctx context.Context, vault *attachedVault, session *attachedHostSession, card *attachedCard) error {
	if held, over := self.checkRegistration(ctx, vault, session); over {
		return errAttachedStale
	} else if !held {
		return errAttachedUnanswered
	}
	row := session.session
	msg := card.opening.Message
	task := msg.Run
	if card.hostId != vault.place.sidecarId || !vault.place.attachedWriter(card.hostId, false) ||
		task.Offer != agentCardIdText(card.hostId)+"/"+row.Session || row.Agent != msg.To.Name || session.hook.RecordStart == nil ||
		!vault.paths.enabled(row.Harness, row.Version, row.Path) || self.eligible == nil || self.consent == nil {
		return errAttachedStale
	}
	if _, err := vault.taskOrigin(card.opening); err != nil {
		return err
	}
	if len(task.Refs) != 0 {
		return errAttachedInput
	}
	if _, err := session.folder(task); err != nil {
		return err
	}
	if session.apart(task) && !session.starts(vault) {
		return errAttachedApart
	}
	if !slices.ContainsFunc(row.Models, func(model *attachedModel) bool {
		return task.Model == "harness/"+row.Harness+"/"+model.Id && slices.Contains(model.Efforts, task.Effort)
	}) {
		return errAttachedSession
	}
	if err := self.eligible(ctx, vault, session.relay); attachedPolicyUnread(err) {
		return errAttachedUnanswered
	} else if err != nil {
		return err
	}
	return self.consent(ctx, row.Harness)
}

// A failed check never transfers task text. Release even when the issuer
// is no longer reachable. No subsequent approval can reuse this attempt.
func (self *AttachedHarnessHost) refuse(ctx context.Context, vault *attachedVault, session *attachedHostSession, card *attachedCard, cause error) error {
	if !self.holdsRegistration(ctx, vault, session) {
		self.release(session, card.opening.Message.Thread)
		return errAttachedStale
	}
	code, reason := "model_refused", "The current model or session policy does not permit this task."
	refusal, blocked := errors.AsType[*AttachedModelRefusal](cause)
	switch {
	case blocked:
		reason = refusal.reason()
	case errors.Is(cause, ErrHarnessSessionQueueFull):
		code, reason = "queue_full", "The session queue is full."
	case errors.Is(cause, errAttachedFolder):
		code, reason = "no_folder", "The device with that session has no such folder."
	case errors.Is(cause, errAttachedApart):
		code, reason = "no_new_session", "The open session can't take this run as asked, and this harness can't start another session."
	case errors.Is(cause, errAttachedDisclosure):
		code, reason = "disclosure_required", "The personal disclosure must be accepted before a task starts."
	case errors.Is(cause, errAttachedSession), errors.Is(cause, errAttachedStale):
		code, reason = "no_such_offer", "The original session or offer is no longer available."
	}
	_, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "refused", Code: code, Reason: reason}, AgentMessageId{})
	self.release(session, card.opening.Message.Thread)
	return err
}

// Withdraw only an unstarted exact reservation. The deterministic terminal
// message is issued after the device queue has serialized against Take.
func (self *AttachedHarnessHost) withdraw(ctx context.Context, vault *attachedVault, session *attachedHostSession, card *attachedCard) error {
	id := card.opening.Message.Thread
	held := session.tasks[id]
	if held == nil || held.started || card.started || !card.withdrawing || held.opening.Message.Id != card.opening.Message.Id ||
		held.opening.SignerSidecarId != card.opening.SignerSidecarId || held.key != session.key() {
		return errAttachedStale
	}
	if err := self.queue.Withdraw(Id(id)); err != nil {
		return err
	}
	delete(session.tasks, id)
	session.session.Queued = session.waiting()
	over, receipt := held.withdrawn(card)
	_, err := vault.reply(ctx, card, over, receipt)
	return err
}

// The end of a request taken back before it started, and the id that answers
// the exact stop that asked for it.
func (self *attachedReservation) withdrawn(card *attachedCard) (*AgentAttachedRun, AgentMessageId) {
	var receipt AgentMessageId
	if card.stopId == attachedWithdrawalId(self.opening) {
		receipt = attachedWithdrawalReceipt(self.opening, card.stopId)
	}
	text := ""
	return &AgentAttachedRun{Op: "result", Text: &text, StopReason: "withdrawn"}, receipt
}

// Nothing can follow a thread's end, so the session reads it no more: a
// session open for a day would else read each of the day's tasks every second.
func (self *attachedHostSession) end(id AgentThreadId) {
	if self.over == nil {
		self.over = map[AgentThreadId]bool{}
	}
	self.over[id] = true
}

// Scan only this registered agent's signed inbox. The verified push time
// orders new work. Existing positions stay in the device queue.
func (self *attachedHostSession) inbox(ctx context.Context, vault *attachedVault) ([]*attachedCard, error) {
	place, err := vault.agents.placeWithRepo()
	if err != nil {
		return nil, err
	}
	readCard := vault.agents.cardReader(ctx, place)
	repo, err := vault.agents.agentRepoRead(place, self.session.Agent, readCard)
	if err != nil {
		return nil, err
	}
	cards := []*attachedCard{}
	over := func(id AgentThreadId) bool { return self.over[id] }
	err = vault.agents.eachThread(ctx, place, vault.agents.threadJudge(ctx, place, readCard), []Id{repo}, over, func(thread *AgentThreadRead) {
		if len(thread.Messages) == 0 {
			return
		}
		if thread.Closed {
			self.end(thread.Thread)
			return
		}
		first := thread.Messages[0].Message
		if first.Run == nil || first.Run.Op != "request" || first.To == nil || first.To.Name != self.session.Agent ||
			first.Run.Offer != agentCardIdText(vault.place.sidecarId)+"/"+self.session.Session {
			return
		}
		if card, err := vault.card(ctx, thread, nil); err == nil && !card.finished() {
			cards = append(cards, card)
		}
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(cards, func(a, b *attachedCard) int {
		if order := a.opening.Time.Compare(b.opening.Time); order != 0 {
			return order
		}
		return Id(a.opening.Message.Thread).Cmp(Id(b.opening.Message.Thread))
	})
	return cards, nil
}

// Each accepted task has a single reservation. An acknowledgement from a
// prior process with no live reservation is never evidence to restart it.
func (self *AttachedHarnessHost) enqueue(ctx context.Context, vault *attachedVault, session *attachedHostSession, ready bool) error {
	cards, err := session.inbox(ctx, vault)
	if err != nil {
		return err
	}
	if session.tasks == nil {
		session.tasks = map[AgentThreadId]*attachedReservation{}
	}
	for _, card := range cards {
		msg := card.opening.Message
		held := session.tasks[msg.Thread]
		if card.started && held == nil && self.leftBehind(msg.Thread) {
			// a session of this name that ended before still has to say how it ended
			continue
		}
		if card.started && held == nil && card.NewSession {
			// the session it had ended with the daemon that started it, or its end
			// could not be told then, and nothing else will answer for it
			text := ""
			if _, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "result", Text: &text, StopReason: attachedSessionClosed}, AgentMessageId{}); err != nil {
				return err
			}
			continue
		}
		if card.started || held != nil && held.started {
			continue
		}
		if held != nil && (held.key != session.key() || held.opening.Message.Id != msg.Id) {
			return errAttachedStale
		}
		if held == nil {
			if card.Acknowledged {
				if err := self.refuse(ctx, vault, session, card, errAttachedStale); err != nil {
					return err
				}
				continue
			}
			if err := self.checkTask(ctx, vault, session, card); errors.Is(err, errAttachedUnanswered) {
				return err
			} else if err != nil {
				if err := self.refuse(ctx, vault, session, card, err); err != nil {
					return err
				}
				continue
			}
			facts, request, err := session.admission(ctx, vault, card, ready)
			var decision HarnessSessionDecision
			if err == nil {
				decision, err = self.queue.Offer(facts, request)
			}
			if err != nil {
				if err := self.refuse(ctx, vault, session, card, err); err != nil {
					return err
				}
				continue
			}
			held = &attachedReservation{opening: card.opening, key: session.key(), handled: map[AgentMessageId]bool{}, queued: decision.Queued, program: request.Program}
			if decision.NewSession {
				held.extra = &attachedNewSession{why: decision.Reason}
			}
			session.tasks[msg.Thread] = held
			session.session.Queued = session.waiting()
			if !card.withdrawing && decision.Queued {
				note := &AgentAttachedRun{Op: "queued", Device: card.Device, Label: session.session.Label, Place: session.session.Queued, CanStart: facts.starts(request)}
				// a sender who chose to queue needs no reason beside what the run waits for
				if request.WhenBusy != HarnessWhenBusyQueue {
					note.Reason = decision.Reason
				}
				if _, err := vault.reply(ctx, card, note, AgentMessageId{}); err != nil {
					self.release(session, msg.Thread)
					return err
				}
			}
		}
		if card.withdrawing {
			if err := self.withdraw(ctx, vault, session, card); err != nil {
				return err
			}
		}
	}
	return nil
}

// Read a fresh, verified prefix of this exact session's thread.
func (self *attachedReservation) latest(ctx context.Context, vault *attachedVault) (*attachedCard, *AgentThreadRead, error) {
	thread, err := vault.agents.Thread(ctx, self.opening.RepoId, self.opening.Message.Thread)
	if err != nil {
		return nil, nil, err
	}
	card, err := vault.card(ctx, thread, nil)
	if err != nil || card.opening.Message.Id != self.opening.Message.Id || card.opening.SignerSidecarId != self.opening.SignerSidecarId ||
		card.opening.PushId != self.opening.PushId {
		return nil, nil, errAttachedStale
	}
	return card, thread, nil
}

// latest, for a caller that gives the run up where its thread no longer
// verifies. again says that this read decides nothing and the next one may: the
// store did not answer, or it answered for only part of the cards that vouch for
// the senders, and the thread does not verify. Only a thread that stays so for as
// long as an attached session's work may take a store is given up.
func (self *attachedReservation) reread(ctx context.Context, vault *attachedVault, now time.Time) (card *attachedCard, thread *AgentThreadRead, again bool, err error) {
	card, thread, err = self.latest(ctx, vault)
	return card, thread, self.readAgain(vault, now, err), err
}

// Whether a read of the run's thread that ended in err decides nothing yet.
func (self *attachedReservation) readAgain(vault *attachedVault, now time.Time, err error) bool {
	if !errors.Is(err, errAttachedStale) {
		self.staleAt = time.Time{}
		return err != nil
	}
	if self.staleAt.IsZero() {
		self.staleAt = now
	}
	return now.Before(self.staleAt.Add(vault.agents.settings.Attached.WatchTimeout))
}

// The local session lock covers both gate checks, queue transition and
// durable receipt. A missing record or failed write delivers nothing.
func (self *AttachedHarnessHost) begin(ctx context.Context, vault *attachedVault, session *attachedHostSession, held *attachedReservation) (*AttachedDelivery, error) {
	if held == nil || held.started || held.extra != nil || held.key != session.key() {
		return nil, errAttachedStale
	}
	id := held.opening.Message.Thread
	card, _, again, err := held.reread(ctx, vault, self.clock.Now())
	if again {
		// the run keeps its place and is tried again: an acknowledged one that lost it here would be refused as left by a
		// session that is gone
		return nil, errAttachedStale
	}
	if err != nil || card.finished() || card.started {
		self.release(session, id)
		return nil, errAttachedStale
	}
	if card.withdrawing {
		return nil, self.withdraw(ctx, vault, session, card)
	}
	if err := self.checkTask(ctx, vault, session, card); errors.Is(err, errAttachedUnanswered) {
		// the run keeps its place here too
		return nil, err
	} else if err != nil {
		return nil, self.refuse(ctx, vault, session, card, err)
	}
	origin, err := vault.taskOrigin(card.opening)
	if err != nil {
		return nil, err
	}
	decision, err := self.queue.Take(Id(id))
	if err != nil {
		return nil, err
	}
	held.started = true
	session.session.Queued = session.waiting()
	if err := session.hook.RecordStart(ctx, origin); err != nil {
		return nil, errors.Join(err, self.refuse(ctx, vault, session, card, err))
	}
	// The record hook can outlive the previous policy read. Check again
	// before a start receipt or task text can leave this process.
	if err := self.checkTask(ctx, vault, session, card); err != nil {
		return nil, self.refuse(ctx, vault, session, card, err)
	}
	start, err := NewAgentMessageId()
	if err != nil {
		return nil, errors.Join(err, self.refuse(ctx, vault, session, card, err))
	}
	if _, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "started", Path: session.session.Path}, start); err != nil {
		// one that waits to be written now may not follow the run's end
		vault.agents.outboxRemove(start)
		self.endUndelivered(ctx, vault, session, held, attachedPolicyEnding(err))
		return nil, err
	}
	if !self.holdsRegistration(ctx, vault, session) {
		self.endUndelivered(ctx, vault, session, held, attachedPolicyEnding(errAttachedStale))
		return nil, errAttachedStale
	}
	// Writing the start receipt can outlive that policy read as well. No task
	// text has left yet, but the card reads started, so the run ends in words.
	err = self.eligible(ctx, vault, session.relay)
	if ctx.Err() != nil {
		self.endUndelivered(ctx, vault, session, held, attachedPolicyEnding(ctx.Err()))
		return nil, errAttachedStale
	}
	if err != nil {
		self.endUndelivered(ctx, vault, session, held, attachedPolicyEnding(err))
		if attachedPolicyRefusal(session.session.Harness, err) {
			return nil, nil
		}
		return nil, errAttachedStale
	}
	held.last = self.clock.Now()
	task := card.opening.Message.Run
	text := harnessQuoteOwnLines(task.Task)
	if origin.Tainted {
		text = HarnessUntrustedText(string(origin.Agent), text)
	}
	return &AttachedDelivery{Thread: id, Op: "request", Model: task.Model, Effort: task.Effort, Text: attachedDeliveryText(session.session, task, text), ReadOnly: task.ReadOnly, NewSession: decision.NewSession}, nil
}

// The task reaches no harness, though its start was written or may have been:
// the write's answer was lost, the adapter left, the session's claim was lost or
// a policy turned on. The asking device may already read that it started, and
// nothing later can answer for it, so the run ends here. An end that can't be
// written now is kept, as any is.
func (self *AttachedHarnessHost) endUndelivered(ctx context.Context, vault *attachedVault, session *attachedHostSession, held *attachedReservation, ending *AgentAttachedRun) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vault.agents.settings.Attached.WatchTimeout)
	defer cancel()
	self.endWithLock(ctx, session, held, ending)
}

// The only pick-up point for an idle adapter. The identity of the relay
// comes from the current server's map, never a caller-supplied string.
func (self *AttachedHarnessHost) Next(ctx context.Context, relay *AttachedHarnessRelay, name, path string, ready bool) (*AttachedDelivery, error) {
	return self.nextOnRoute(ctx, relay, name, path, ready, nil)
}

// Only the watcher that supplied this path may use it to start a run.
// Periodic polls can acknowledge a queued task without consuming it.
func (self *AttachedHarnessHost) nextWithLock(ctx context.Context, relay *AttachedHarnessRelay, name, path string, ready bool, watch *AttachedHarnessWatch) (*AttachedDelivery, error) {
	session := self.sessions[name]
	if session == nil || self.queue == nil || session.relay != relay || session.session.Path != path || ready && session.watch != watch {
		return nil, errAttachedStale
	}
	// Inspection alone never competes with the ordinary task queue.
	for _, run := range self.finishing {
		if run.proof.Session == name {
			return nil, nil
		}
	}
	vault, err := self.vault()
	if err != nil {
		return nil, err
	}
	if held, over := self.checkRegistration(ctx, vault, session); !held {
		if !over {
			return nil, errors.Join(errAttachedStale, ctx.Err())
		}
		self.forget(name)
		return nil, errors.Join(errAttachedStale, self.publish(ctx))
	}
	before := session.waiting()
	defer func() {
		if before != session.waiting() {
			self.publish(ctx)
		}
	}()
	ready = ready && session.session.Idle
	if err := self.enqueue(ctx, vault, session, ready); err != nil {
		return nil, err
	}
	if !ready {
		return nil, nil
	}
	for _, held := range session.tasks {
		if held.inSession() {
			return nil, nil
		}
		if !held.started && !held.queued && held.extra == nil {
			return self.begin(ctx, vault, session, held)
		}
	}
	if promoted, ok := self.queue.Idle(session.key()); ok {
		held := session.tasks[AgentThreadId(promoted.Id)]
		if held != nil {
			// it has the session's place from here on, whether or not it can start now
			held.queued = false
		}
		return self.begin(ctx, vault, session, held)
	}
	return nil, nil
}
