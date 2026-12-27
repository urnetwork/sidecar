//go:build !ios_extension

// The person's press in the key origin's own sheet, for an act that a page may not vouch for and that takes no passkey: it
// costs nobody money and loses nothing (cloud_confirm.go). It runs as a session of the channel's, as a passkey's ceremony
// does, so one is asked at a time, it waits no longer than a prompt, and a cancel ends it. Nothing is signed. The key origin's
// document alone answers it, as it alone answers a passkey's ceremony (the Worker's presence_answer), and neither answer
// counts for the other.

package sidecar

import (
	"context"
)

// Asks for the press with the lines that the sheet draws, and answers nil once it came. ask hands on the one step, as
// PresenceCheck's.
func (self *PageApprovalChannel) Press(ctx context.Context, facts []*ApprovalLine, ask func(step *PagePresenceStep)) error {
	if err := self.ready(ctx); err != nil {
		return err
	}
	ended := make(chan error, 1)
	step, err := self.beginPresence(ctx, func(sessionCtx context.Context, session *pagePresenceSession) error {
		stop := context.AfterFunc(ctx, session.cancel)
		defer stop()
		if _, err := session.ask(PagePresenceCeremony{Operation: PagePresencePress, Facts: facts}); err != nil {
			return err
		}
		if err := self.ready(sessionCtx); err != nil {
			return err
		}
		// a press can overtake the cancel of a caller who left
		return ctx.Err()
	}, func(err error) {
		ended <- err
	})
	if err != nil {
		return err
	}
	ask(step)
	return <-ended
}

// Takes the press that a ceremony waits for; false where none does.
func (self *pagePresenceSession) press() bool {
	round := self.takeAsked(true)
	if round == nil {
		return false
	}
	round.answers <- &PagePresenceAnswer{}
	return true
}

// Takes the person's press for the waiting session sessionId, and answers the session's next step. ErrPagePresenceSession
// for one that waits for a passkey.
func (self *PageApprovalChannel) PressPresence(ctx context.Context, sessionId string) (*PagePresenceStep, error) {
	if err := self.ready(ctx); err != nil {
		return nil, err
	}
	session := self.presenceSession(sessionId)
	if session == nil || !session.press() {
		return nil, ErrPagePresenceSession
	}
	return self.nextPresence(ctx, session)
}
