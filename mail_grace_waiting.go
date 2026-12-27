//go:build !sidecar_http && !ios_extension

// The member's mailbox's waiting deposits in a downgrade's grace (mail_grace.go's waiting row; D-MAIL-21), through the
// mail component's running ingestor, which the page Worker's leg does not run.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"
)

// How long a list shows the waiting mail it read last. Reading it opens every deposit that stands, and all that changes
// of it in a grace is mail that comes in.
const mailWaitingKeepTimeout = time.Minute

// The member's mailbox's waiting deposits (MailIngestor.Waiting) through its running ingestor: ErrMailNoMailbox before
// the component has one.
func (self *MailClient) WaitingMail(ctx context.Context) (*MailWaitingList, error) {
	ingestor := self.waitingIngestor()
	if ingestor == nil {
		return nil, ErrMailNoMailbox
	}
	return ingestor.Waiting(ctx)
}

// The waiting mail a list shows now, nil outside a grace that holds the mail repos and on a device that runs no ingest
// for the mailbox. A read that fails holds no list back: what it read is shown, with more said to wait.
func (self *MailClient) waitingList(ctx context.Context) *MailWaitingList {
	if !self.mailWaits() {
		return nil
	}
	run, list := func() (*mailComponentRun, *MailWaitingList) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run, ok := self.componentRun.(*mailComponentRun)
		if !ok || run == nil || run.waitingMail == nil || run.waitingMailTime.Add(mailWaitingKeepTimeout).Compare(self.clock.Now()) <= 0 {
			return run, nil
		}
		return run, run.waitingMail
	}()
	if list != nil {
		return list
	}
	list, err := self.WaitingMail(ctx)
	if errors.Is(err, ErrMailNoMailbox) || errors.Is(err, ErrMailNotIngester) {
		return nil
	}
	if err != nil {
		self.log.Warningf("[mail]the waiting mail was not read whole: %v", err)
		return &MailWaitingList{Waiting: list.Waiting, More: true}
	}
	if run != nil {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run.waitingMail, run.waitingMailTime = list, self.clock.Now()
	}
	return list
}

// What waits of the mail that a list of args' folder would show once it is written (waitingViewEntries), and whether
// more waits than was read.
func (self *MailClient) waitingEntries(ctx context.Context, args *MailListArgs) ([]*MailViewEntry, bool) {
	entries, more := self.waitingViewEntries(ctx)
	return slices.DeleteFunc(entries, func(entry *MailViewEntry) bool { return !mailFolderHolds(args, entry.Flags, entry.Spam) }), more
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
