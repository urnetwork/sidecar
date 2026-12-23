//go:build !sidecar_http && !ios_extension

// The member's mailbox's waiting deposits in a downgrade's grace (mail_grace.go's waiting row; D-MAIL-21), through the
// mail component's running ingestor, which the page Worker's leg does not run.

package sidecar

import (
	"context"
)

// The member's mailbox's waiting deposits (MailIngestor.Waiting) through its running ingestor: ErrMailNoMailbox before
// the component has one.
func (self *MailClient) WaitingMail(ctx context.Context) (*MailWaitingList, error) {
	ingestor := self.waitingIngestor()
	if ingestor == nil {
		return nil, ErrMailNoMailbox
	}
	return ingestor.Waiting(ctx)
}

// The running component's ingestor of the member's mailbox, nil before it has one.
func (self *MailClient) waitingIngestor() *MailIngestor {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run, ok := self.componentRun.(*mailComponentRun); ok && run != nil {
		return run.ingestor
	}
	return nil
}
