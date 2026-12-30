//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Bind each attached turn to the session and its accepted task.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// The adapter is the authority on available operations. An arbitrary
// thread id from a listener never selects a reservation.
func (self *AttachedHarnessHost) active(ctx context.Context, relay *AttachedHarnessRelay, name, path string) (*attachedVault, *attachedHostSession, *attachedReservation, *attachedCard, *AgentThreadRead, error) {
	session := self.sessions[name]
	if session == nil || relay == nil || session.relay != relay || session.session.Path != path {
		return nil, nil, nil, nil, nil, errAttachedStale
	}
	var active *attachedReservation
	for _, held := range session.tasks {
		if held.inSession() {
			if active != nil {
				return nil, nil, nil, nil, nil, errAttachedStale
			}
			active = held
		}
	}
	if active == nil {
		return nil, session, nil, nil, nil, nil
	}
	vault, err := self.vault()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	card, thread, err := active.latest(ctx, vault)
	if err != nil || card.finished() || !card.started || active.key != session.key() || !self.holdsSession(ctx, vault, session) {
		return nil, nil, nil, nil, nil, errAttachedStale
	}
	return vault, session, active, card, thread, nil
}

// Return each ordered, signed control once. A stop with no documented
// abort sends a notice and leaves the current turn to finish.
func (self *AttachedHarnessHost) Control(ctx context.Context, relay *AttachedHarnessRelay, name, path string, afterTurn bool) (*AttachedDelivery, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, session, held, card, thread, err := self.active(ctx, relay, name, path)
	if err != nil || held == nil {
		return nil, err
	}
	binary := relay.Binary
	for _, entry := range thread.Messages {
		message := entry.Message
		run := message.Run
		if held.handled[message.Id] || run == nil {
			continue
		}
		switch run.Op {
		case "stop":
			held.handled[message.Id] = true
			if binary == "claude" || binary == "gemini" || binary == "codex" && path == "app-server" {
				return &AttachedDelivery{Thread: thread.Thread, Op: "stop"}, nil
			}
			if int(card.latest) < vault.agents.settings.Attached.ProgressMaxCount-1 {
				_, err = vault.reply(ctx, card, &AgentAttachedRun{Op: "progress", State: "working", Notice: "cannot stop"}, AgentMessageId{})
			}
			return nil, err
		case "steer":
			if card.withdrawing {
				continue
			}
			if !afterTurn && (run.Mode == "follow_up" || path != "app-server" && path != "mod") {
				return nil, nil
			}
			if err := self.checkTask(ctx, vault, session, card); err != nil {
				return nil, err
			}
			held.handled[message.Id] = true
			text := harnessQuoteOwnLines(*run.Text)
			if entry.attachedTaint {
				text = HarnessUntrustedText(string(message.From.Name), text)
			}
			return &AttachedDelivery{Thread: thread.Thread, Op: "steer", Text: text, Mode: run.Mode}, nil
		}
	}
	return nil, nil
}

// A transition has its own message, with capacity left for the final
// result. The periodic notice never carries any tool output.
func (self *AttachedHarnessHost) Working(ctx context.Context, relay *AttachedHarnessRelay, name, path string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, _, held, card, _, err := self.active(ctx, relay, name, path)
	if err != nil || held == nil {
		return err
	}
	return self.working(ctx, vault, held, card)
}

// The periodic notice of one started run, once its interval has passed.
func (self *AttachedHarnessHost) working(ctx context.Context, vault *attachedVault, held *attachedReservation, card *attachedCard) error {
	settings := vault.agents.settings.Attached
	now := self.clock.Now()
	if card.State == "waiting" || card.withdrawing || int(card.latest) >= settings.ProgressMaxCount-1 ||
		now.Before(held.last.Add(settings.WorkingInterval)) {
		return nil
	}
	text := attachedStillWorking
	_, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "progress", State: "working", Text: &text}, AgentMessageId{})
	if err == nil {
		held.last = now
	}
	return err
}

// Only the active task can finish. An adapter reports only its final
// message and stop reason. No later event can reopen this turn. No error means
// the end is the host's to tell, now or at a later poll.
func (self *AttachedHarnessHost) Complete(ctx context.Context, relay *AttachedHarnessRelay, name, path string, id AgentThreadId, text, reason, limit string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.completeWithLock(ctx, relay, name, path, id, text, reason, limit)
}

// Seal a terminal answer under the same lock as the attempted handoff. The run
// is found in memory and its end kept, so a thread that can't be read or written
// now loses no result, and no later turn of the session answers for the run.
func (self *AttachedHarnessHost) completeWithLock(ctx context.Context, relay *AttachedHarnessRelay, name, path string, id AgentThreadId, text, reason, limit string) error {
	session, held := self.running(relay, name, id)
	if held == nil || session.session.Path != path || held.key != session.key() || self.eligible == nil || reason == "withdrawn" {
		return errAttachedStale
	}
	if vault, err := self.vault(); err == nil && attachedPolicyRefusal(session.session.Harness, self.eligible(ctx, vault, relay)) {
		// the policy ends the run, by its own name and with no result
		return errAttachedStale
	}
	self.endWithLock(ctx, session, held, &AgentAttachedRun{Text: &text, StopReason: reason, Limit: limit})
	return nil
}

// The relay's session and the task it works on now, from memory alone, nil where
// it works on another or none.
func (self *AttachedHarnessHost) running(relay *AttachedHarnessRelay, name string, task AgentThreadId) (*attachedHostSession, *attachedReservation) {
	session := self.sessions[name]
	if session == nil || relay == nil || session.relay != relay {
		return nil, nil
	}
	held := session.tasks[task]
	if held == nil || !held.inSession() {
		return nil, nil
	}
	return session, held
}

// Finish task with the turn it ran in, whose hook did not stay for the next, or
// had no route to one. A stop that came first is what ended a turn that is done.
// A follow-up has no hook to go to, so it ends unanswered with the run. An app
// server reports its own turns' ends.
func (self *AttachedHarnessHost) EndTurn(ctx context.Context, relay *AttachedHarnessRelay, name string, task AgentThreadId, text, reason, limit string) error {
	// a policy that stands against the session ends the run first, by its name; a
	// route that can't be read, as while the store is away, still ends the turn
	_, refused := self.Route(ctx, relay, name)
	self.stateLock.Lock()
	session, held := self.running(relay, name, task)
	path := ""
	if held != nil {
		path = session.session.Path
	}
	self.stateLock.Unlock()
	switch path {
	case "":
		return refused
	case "app-server":
		return nil
	}
	if reason == "done" {
		// a control that cannot be read or answered leaves the result as it is
		if action, err := self.Control(ctx, relay, name, path, true); err == nil && action != nil && action.Op == "stop" {
			reason = "stopped"
		}
	}
	return self.Complete(ctx, relay, name, path, task, text, reason, limit)
}

// An adapter may report a single permission without supplying any answer.
// The requesting device receives only the session's actual prompt.
func (self *AttachedHarnessHost) prompt(ctx context.Context, relay *AttachedHarnessRelay, name, path string, task AgentThreadId, tool, text string, canRelay bool) (*attachedReservation, AgentMessageId, time.Time, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, session, held, card, _, err := self.active(ctx, relay, name, path)
	if err != nil {
		return nil, AgentMessageId{}, time.Time{}, err
	}
	if held == nil || task == (AgentThreadId{}) || held.opening.Message.Thread != task || card.withdrawing || int(card.latest) >= vault.agents.settings.Attached.ProgressMaxCount-2 {
		return nil, AgentMessageId{}, time.Time{}, errAttachedStale
	}
	if err := self.checkTask(ctx, vault, session, card); err != nil {
		return nil, AgentMessageId{}, time.Time{}, err
	}
	at := "session"
	if canRelay && (relay.Binary == "claude" || relay.Binary == "codex" && path == "app-server" || relay.Binary == "agy" || relay.Binary == "copilot") {
		at = "relay"
	}
	deadline := self.clock.Now().Add(vault.agents.settings.Attached.PromptRelayTimeout)
	sent, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "prompt", Tool: tool, Text: &text, At: at}, AgentMessageId{})
	if err != nil {
		return nil, AgentMessageId{}, time.Time{}, err
	}
	held.prompted, held.resumed = true, false
	if at != "relay" {
		return nil, AgentMessageId{}, time.Time{}, nil
	}
	return held, sent.Message.Id, deadline, nil
}

// A tool call of the active task ended, so whatever prompt it waited at was
// answered. An answer given at the session itself is told to the asking device
// here, whose card would wait on the prompt until the result. A word that does
// not land is told again at each of the host's polls (arm).
func (self *AttachedHarnessHost) Resumed(ctx context.Context, relay *AttachedHarnessRelay, name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	session := self.sessions[name]
	if session == nil || session.relay != relay || !session.prompted() {
		return nil
	}
	for _, held := range session.tasks {
		if held.inSession() {
			held.resumed = held.prompted
		}
	}
	return self.tellResumedWithLock(ctx, session)
}

// Tells the asking device that the session's task goes on from its prompt,
// where that is still to be told.
func (self *AttachedHarnessHost) tellResumedWithLock(ctx context.Context, session *attachedHostSession) error {
	if !session.resumed() {
		return nil
	}
	vault, _, held, card, _, err := self.active(ctx, session.relay, session.session.Session, session.session.Path)
	if err != nil || held == nil {
		return err
	}
	if card.State == "waiting" && int(card.latest) < vault.agents.settings.Attached.ProgressMaxCount-1 {
		if _, err := vault.reply(ctx, card, &AgentAttachedRun{Op: "progress", State: "working"}, AgentMessageId{}); err != nil {
			return err
		}
	}
	held.prompted, held.resumed = false, false
	return nil
}

// Whether a started task has shown a prompt that no tool call has followed.
func (self *attachedHostSession) prompted() bool {
	for _, held := range self.tasks {
		if held.inSession() && held.prompted {
			return true
		}
	}
	return false
}

// Whether a started task went on from its prompt and the asking device is still
// to be told.
func (self *attachedHostSession) resumed() bool {
	for _, held := range self.tasks {
		if held.inSession() && held.resumed {
			return true
		}
	}
	return false
}

// A later prompt replaces the earlier one even if their display text is
// identical. The verified card checks signer, thread and calling device.
func (self *AttachedHarnessHost) decision(ctx context.Context, relay *AttachedHarnessRelay, name, path string, expected *attachedReservation, prompt AgentMessageId, deadline time.Time) (string, time.Duration, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	vault, session, held, card, thread, err := self.active(ctx, relay, name, path)
	if err != nil {
		return "", 0, err
	}
	if held != expected || held == nil || card.withdrawing || !self.clock.Now().Before(deadline) {
		return "", 0, errAttachedStale
	}
	if card.Prompt != nil && card.Prompt.Id == prompt.String() && card.Prompt.Relayed {
		return "", min(vault.agents.settings.WatchPassMinInterval, deadline.Sub(self.clock.Now())), nil
	}
	answer, err := self.answer(ctx, vault, session, held, card, thread, prompt, deadline)
	return answer, 0, err
}

// The person's own answer to one prompt, taken once: signed on their input path
// by the device that sent the run, for this prompt and before its deadline. A
// steer may follow it in the thread.
func (self *AttachedHarnessHost) answer(ctx context.Context, vault *attachedVault, session *attachedHostSession, held *attachedReservation, card *attachedCard, thread *AgentThreadRead, prompt AgentMessageId, deadline time.Time) (string, error) {
	index := slices.IndexFunc(thread.Messages, func(read *AgentMessageRead) bool {
		return read.Message.Run != nil && read.Message.Run.Op == "answer" && read.Message.Run.Prompt == prompt.String()
	})
	if index < 0 {
		return "", errAttachedStale
	}
	last := thread.Messages[index]
	op := last.Message.Run
	if !vault.place.attachedSender(last, true) ||
		last.SignerSidecarId != held.opening.SignerSidecarId || held.handled[prompt] || op.Decision != "allow" && op.Decision != "deny" {
		return "", errAttachedStale
	}
	if err := self.checkTask(ctx, vault, session, card); err != nil {
		return "", err
	}
	if !self.clock.Now().Before(deadline) || ctx.Err() != nil {
		return "", errAttachedStale
	}
	held.handled[prompt] = true
	return op.Decision, nil
}

// Only allow or deny for this one live prompt may be returned. No answer,
// timeout, disconnection or read failure leaves it at the session's own UI.
func (self *AttachedHarnessHost) PermissionFor(ctx context.Context, relay *AttachedHarnessRelay, name, path string, task AgentThreadId, tool, text string, canRelay bool) (string, error) {
	held, id, deadline, err := self.prompt(ctx, relay, name, path, task, tool, text, canRelay)
	if err != nil || held == nil {
		return "", err
	}
	wait := &HarnessWait{Row: "K-38", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsRun,
		On: "the connected harness's permission prompt", Deadline: deadline}
	var answer string
	expired := func() error { return errors.New("permission remains at the session") }
	read := func(ctx context.Context) (time.Duration, error) {
		decision, delay, err := self.decision(ctx, relay, name, path, held, id, deadline)
		if err != nil {
			return 0, err
		}
		if decision != "" {
			answer = decision
			return 0, ctx.Err()
		}
		if delay <= 0 {
			return 0, expired()
		}
		return delay, nil
	}
	if err := waitAttached(ctx, self.clock, wait, read, expired); err != nil {
		return "", err
	}
	return answer, nil
}

// The host may acknowledge waiting requests without taking a slot. This
// makes pre-start withdrawal possible between hooks and on an idle desktop.
func (self *AttachedHarnessHost) arm() {
	if self.queue == nil || self.pollStop != nil || len(self.sessions) == 0 {
		return
	}
	if self.keychainClosed() {
		self.awaitKeychain()
		return
	}
	vault, err := self.vault()
	if err != nil {
		// publish arms it again once it can write
		self.asleep = true
		if self.settings != nil {
			self.publishIn(self.settings.WatchRetryWait)
		}
		return
	}
	wait := vault.agents.settings.WatchPassMinInterval
	if wait <= 0 {
		return
	}
	self.pollStop = self.clock.AfterFunc(wait, func() {
		self.stateLock.Lock()
		collected := []*attachedHostSession{}
		if !self.keychainClosed() {
			for _, session := range self.sessions {
				collected = append(collected, session)
			}
		}
		self.stateLock.Unlock()
		for _, session := range collected {
			ctx := context.Background()
			self.pollDelivery(ctx, session)
			self.pollNewSessions(ctx, session)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				// one that ended since the pass began has nobody left to tell
				if self.sessions[session.session.Session] == session {
					self.tellResumedWithLock(ctx, session)
				}
			}()
			self.Working(ctx, session.relay, session.session.Session, session.session.Path)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.pollStop = nil
		self.arm()
	})
}
