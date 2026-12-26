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
	ingestor := func() *MailIngestor {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if run, ok := self.componentRun.(*mailComponentRun); ok {
			return run.ingestor
		}
		return nil
	}()
	if ingestor == nil {
		return nil, ErrMailNoMailbox
	}
	return ingestor.Waiting(ctx)
}

// What waits of the mail that a list of args' folder would show once it is written, newest first and by the mailbox's own
// spam rule, and whether more waits than was read. None outside a grace that holds the mail repos, nor on a device that
// runs no ingest for the mailbox. A read that fails holds no list back: what it read is shown, with more said to wait.
func (self *MailClient) waitingEntries(ctx context.Context, args *MailListArgs) ([]*MailViewEntry, bool) {
	if !self.mailWaits() {
		return nil, false
	}
	run, list := func() (*mailComponentRun, *MailWaitingList) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run, ok := self.componentRun.(*mailComponentRun)
		if !ok || run.waitingMail == nil || run.waitingMailTime.Add(mailWaitingKeepTimeout).Compare(self.clock.Now()) <= 0 {
			return run, nil
		}
		return run, run.waitingMail
	}()
	if list == nil {
		var err error
		list, err = self.WaitingMail(ctx)
		if errors.Is(err, ErrMailNoMailbox) || errors.Is(err, ErrMailNotIngester) {
			return nil, false
		}
		if err != nil {
			self.log.Warningf("[mail]the waiting mail was not read whole: %v", err)
			list = &MailWaitingList{Waiting: list.Waiting, More: true}
		} else if run != nil {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				run.waitingMail, run.waitingMailTime = list, self.clock.Now()
			}()
		}
	}
	entries := MailWaitingViewEntries(list)
	for _, entry := range entries {
		entry.Spam = self.settings.Store.SpamScoreThreshold <= entry.Entry.GetSpamScore()
	}
	return slices.DeleteFunc(entries, func(entry *MailViewEntry) bool { return !mailFolderHolds(args, entry.Flags, entry.Spam) }), list.More
}
