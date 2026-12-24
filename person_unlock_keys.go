//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The computer's own unlock before an act on ur's keys that asks for no secret of the person's (§5.9; owner decisions
// 1151, 1178). The first pass over ur's keys has no older one to ask for, so a program of the person's that sent the
// confirmation could lock the person out of their own keys, or hold a pass of its own to them. The computer asks for the
// person first, where it has an unlock to ask for. A headless computer or an install without the helper has none, and
// there the confirmation stands alone.
//
// What this doesn't stop: a program of the same person can end the session's polkit agent and so make this computer one
// without an unlock, and one that reads ur's memory or key store needs no pass at all.

package sidecar

import (
	"context"
	"errors"
)

// The refusals that say that this computer has nothing to ask with, and not that the person said no.
var personUnlockNone = map[PersonUnlockReason]bool{
	PersonUnlockNoDisplay: true, PersonUnlockNoAgent: true, PersonUnlockNotSetUp: true, PersonUnlockNotInstalled: true,
	PersonUnlockNeverAsks: true, PersonUnlockUnsupported: true,
}

// Asks the person at this computer before the call sets the first pass over ur's keys. Nil once they unlocked, and where
// this computer has no unlock to ask for, which the log says. A *PersonUnlockRefusal otherwise, PersonUnlockEnded for a
// caller that left meanwhile. The call is one that the dispatch has found confirmed.
func (self *DaemonCall) AskFirstPass(ctx context.Context) error {
	err := self.askPerson(ctx, &PersonUnlockPrompt{Purpose: PersonUnlockFirstPass})
	if refusal := (*PersonUnlockRefusal)(nil); errors.As(err, &refusal) && personUnlockNone[refusal.Reason] {
		self.daemon.log.Infof("[key]a first pass is set without an unlock of this computer: %s", refusal.Reason)
		return nil
	}
	return err
}

// Asks the person at this computer to unlock for prompt, on behalf of a call that the dispatch has found confirmed: nil
// once they did, a *PersonUnlockRefusal otherwise. The prompt goes with the caller's session, and a yes that came as the
// caller left is none.
func (self *DaemonCall) askPerson(ctx context.Context, prompt *PersonUnlockPrompt) error {
	if self.daemon == nil || !self.Confirmed {
		return &PersonUnlockRefusal{Reason: PersonUnlockFailed}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-self.SessionDone:
			cancel()
		case <-ctx.Done():
		}
	}()
	err := self.daemon.askPerson(ctx, prompt)
	if err == nil && ctx.Err() != nil {
		return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
	}
	return err
}
