//go:build !ios_extension && !sidecar_http

// QD-2127. Change a busy choice by withdrawing the original, then opening
// a distinct task only on a signed receipt from the original session. The
// initiating call owns the wait. No watcher or retry completes it later.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var errAttachedPending = errors.New("withdrawal_pending")

// Two racing taps address one create-only withdrawal. The thread belongs to
// the exact device that opened it, even for another device of the same person.
func attachedWithdrawalId(opening *AgentMessageRead) AgentMessageId {
	request := opening.Message
	return AgentMessageId(agentMessageDerived("urnetwork-sidecar-v1/attached-withdraw", request.Thread[:], request.Id[:], opening.SignerSidecarId[:]))
}

// A legacy result cannot prove that the queue serialized withdrawal with
// dispatch. This id identifies the receipt, never the authority that signed it.
func attachedWithdrawalReceipt(opening *AgentMessageRead, stop AgentMessageId) AgentMessageId {
	request := opening.Message
	return AgentMessageId(agentMessageDerived("urnetwork-sidecar-v1/attached-withdrawn", request.Thread[:], request.Id[:], stop[:]))
}

// Called only on an authenticated thread. Even an id match cannot convert a
// started run, ordinary stop or refusal into a withdrawal.
func (self *attachedCard) withdrawnBy(opening *AgentMessageRead) bool {
	return !self.started && self.withdrawing && self.State == "stopped" && self.Stopped == "withdrawn" &&
		self.opening.SignerSidecarId == opening.SignerSidecarId && self.opening.Message.Thread == opening.Message.Thread &&
		self.opening.Message.Id == opening.Message.Id && self.opening.RepoId == opening.RepoId &&
		self.stopId == attachedWithdrawalId(opening) && self.receipt == attachedWithdrawalReceipt(opening, self.stopId)
}

// The receiving host changes availability when it removes the queued request.
// A different permission, model set, session, agent, release or enrollment
// requires fresh review. A refresh of the same file does not.
func (self *AttachedModelChoice) switchReview(network Id, generation int64, place *agentsPlace) (string, error) {
	data, err := json.Marshal([]any{network, generation, place.memberId, place.sidecarId, self.offer.hostId, self.offer.agentId,
		self.Device, self.offer.session.reviewed(), self.Disclosure, self.Effort, self.Name, self.WhenBusy})
	return string(data), err
}

// Whether review, which switchReview gave for listed, is this choice's but for
// the path by which its session takes a task.
func (self *AttachedModelChoice) movedPath(listed *AttachedModelChoice, review string, network Id, generation int64, place *agentsPlace) bool {
	session, offer, choice := *self.offer.session, *self.offer, *self
	if session.Path == listed.offer.session.Path {
		return false
	}
	session.Path = listed.offer.session.Path
	offer.session, choice.offer = &session, &offer
	before, err := choice.switchReview(network, generation, place)
	return err == nil && before == review
}

// Resolve the exact request again, rather than matching an alias or picking
// another live session with a similar name.
func (self *Sidecar) attachedContinuation(ctx context.Context, vault *attachedVault, opening *AgentMessageRead) (*AttachedModelChoice, string, error) {
	identity := self.Identity()
	if identity == nil || identity.SidecarId != vault.place.sidecarId {
		return nil, "", errAttachedStale
	}
	choices, err := self.attachedChoices(ctx, vault)
	if err != nil {
		return nil, "", err
	}
	request := opening.Message.Run
	for _, choice := range choices {
		if choice.Closed || choice.offer.name() != request.Offer || choice.Name != request.Model ||
			choice.Effort != request.Effort || choice.offer.session.Agent != opening.Message.To.Name {
			continue
		}
		if err := self.reviewAttached(ctx, choice, nil); err != nil {
			return nil, "", err
		}
		review, err := choice.switchReview(identity.NetworkId, identity.Generation, vault.place)
		return choice, review, err
	}
	return nil, "", errAttachedStale
}

// Wait for one proof from this thread. A timeout, a lost connection or any
// unknown outcome leaves the task withdrawn or pending, with no replacement.
func (self *attachedVault) awaitWithdrawal(ctx context.Context, opening *AgentMessageRead) error {
	settings := self.agents.settings
	interval, timeout := settings.WatchPassMinInterval, settings.Attached.WatchTimeout
	if timeout <= 0 || interval <= 0 {
		return errAttachedPending
	}
	deadline := self.agents.clock.Now().Add(timeout)
	// Bound only the local observation. The queued task stays pending
	// until its own session signs an exact withdrawal or start.
	wait := &HarnessWait{Row: "K-35", Cause: HarnessWaitSession, Holds: HarnessWaitHoldsCall,
		On: "the connected harness's withdrawal receipt", Deadline: deadline}
	read := func(ctx context.Context) (time.Duration, error) {
		thread, err := self.agents.Thread(ctx, opening.RepoId, opening.Message.Thread)
		if err != nil {
			return 0, err
		}
		current, err := self.card(ctx, thread, nil)
		if err != nil || current.started || !current.withdrawing {
			return 0, errAttachedStale
		}
		if !self.agents.clock.Now().Before(deadline) {
			return 0, errAttachedPending
		}
		if current.finished() {
			if !current.withdrawnBy(opening) {
				return 0, errAttachedStale
			}
			return 0, ctx.Err()
		}
		return interval, ctx.Err()
	}
	return waitAttached(ctx, self.agents.clock, wait, read, func() error { return errAttachedPending })
}

// Recheck the exact admission immediately before each action. A second
// caller that finds the same stop already written cannot initiate another run.
func (self *Sidecar) switchAttached(ctx context.Context, vault *attachedVault, card *attachedCard, input *attachedSteer) error {
	if input.Text != "" || input.Mode != "" || input.WhenBusy == "" || input.WhenBusy != card.SwitchTo || card.started || !card.Stoppable ||
		!card.opening.isOwnPerson() || card.opening.SignerSidecarId != vault.place.sidecarId {
		return errAttachedInput
	}
	opening := card.opening
	_, before, err := self.attachedContinuation(ctx, vault, opening)
	if err != nil {
		return err
	}
	withdrawal, err := vault.postPerson(ctx, "", card, &AgentAttachedRun{Op: "stop"})
	if err != nil {
		return err
	}
	if withdrawal.Duplicate || withdrawal.Message.Id != attachedWithdrawalId(opening) {
		return errAttachedPending
	}
	if err := vault.awaitWithdrawal(ctx, opening); err != nil {
		return err
	}
	current, err := self.attachedVault()
	if err != nil {
		return err
	}
	choice, after, err := self.attachedContinuation(ctx, current, opening)
	if err != nil {
		return err
	}
	if before != after {
		return errAttachedStale
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	replacement := *opening.Message.Run
	replacement.WhenBusy = input.WhenBusy
	if !replacement.valid(current.agents.settings) {
		return errAttachedInput
	}
	_, err = self.postReviewedPerson(ctx, current, choice, nil, &replacement)
	return err
}
