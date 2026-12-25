//go:build !sidecar_http && !ios_extension

// The forwards and relays still due (§15.10's forwarding; MAIL-M9-04). Ingest offers a message for forwarding once, on
// the reader whose push wrote it, and consumes its deposit: a standing that did not read then, an api or a store away, a
// lost answer to the push or a restart would leave a message the member had asked to have forwarded in the mailbox alone,
// with no word to anybody. So the reader keeps it due in its sealed store:
//
//	noted     before the push that writes it, each new message to a burner or a reverse alias of this network, by its id
//	          and month
//	judged    at a retry by the row the mailbox holds, never by what this reader sealed: the push may have lost to
//	          another reader's, whose spam score and DMARC verdict are the message's (D-MAIL-14), and which may have
//	          filed it blocked, and then it goes nowhere, as it goes nowhere there
//	settled   once considerForward decides, whichever way: forwarded, relayed, refused or none. Its effect key is the
//	          message's own, so a retry after a queue that did commit finds that entry, and nothing goes twice
//	retried   by the mail component's pass, DueRetryInterval after the try that failed, doubling up to DueRetryMaxInterval
//	ended     DueLifetime after it was noted, §14.4's 5 days, with a line in the log; a message whose push never committed
//	          is let go DueAbsentTimeout after it, since its deposit stands and notes it again
//
// A due file is sealed with the rest of the client's store. It names no address, and nothing here logs one (I-13).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The sealed store's files of the messages due, each named by its message's id.
const mailForwardDuePrefix = "forward-due/"

// One message due, as this device keeps it.
type mailForwardDue struct {
	Id    Id            `json:"id"`
	Month MailYearMonth `json:"month"`
	// When it was noted, and from when it is tried again
	Time     time.Time `json:"time"`
	NextTime time.Time `json:"next_time"`
	// The wait before NextTime, which the next doubles
	Wait time.Duration `json:"wait"`
}

// Its file's name.
func (self *mailForwardDue) name() string {
	return mailForwardDuePrefix + self.Id.String()
}

// Whether message is to an address whose mail may be forwarded or relayed: a burner or a reverse alias of this network.
func (self *MailClient) mayForward(message *MailMessage) bool {
	if message == nil || message.Entry == nil || message.Merged {
		return false
	}
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	recipient, err := ParseMailRecipient(row.Root, message.Entry.GetAddress())
	return err == nil && recipient.Zone.OfNetwork(row) && (recipient.Kind == MailAddressKindBurner || recipient.Kind == MailAddressKindReverseAlias)
}

// Keeps message due before the push that writes it. A store that does not take the file is logged and holds no mail back:
// the message is filed and forwarded as before, only not again.
func (self *MailClient) noteForwardDue(message *MailMessage) {
	if self.store == nil || !self.mayForward(message) {
		return
	}
	now, wait := self.clock.Now(), self.forwardSettings().DueRetryInterval
	err := self.putForwardDue(&mailForwardDue{Id: message.Id, Month: message.Month, Time: now, NextTime: now.Add(wait), Wait: wait})
	if err != nil {
		self.log.Warningf("[mail]a message to forward was not kept due: %v", err)
	}
}

// Writes due's file whole, replacing one before.
func (self *MailClient) putForwardDue(due *mailForwardDue) error {
	return self.putForwardFile(due.name(), due)
}

// The message name's file keeps due, nil for one settled since the list or that does not decode, which no try can use.
func (self *MailClient) readForwardDue(name string) (*mailForwardDue, error) {
	due := &mailForwardDue{}
	found, err := self.readForwardFile(name, due)
	if err != nil || !found || due.Id == (Id{}) || due.name() != name || due.Time.IsZero() {
		return nil, err
	}
	return due, nil
}

// considerForward's word on message, refused for good where no host could ever send what it would queue, such as a reply
// to a sender whose address no RCPT carries.
func (self *MailClient) decideForward(ctx context.Context, message *MailMessage) (mailForwardDecision, error) {
	decision, err := self.considerForward(ctx, message)
	if errors.Is(err, ErrMailOutboxInvalid) {
		return mailForwardRefused, nil
	}
	return decision, err
}

// decideForward for a message ingest wrote, its due file gone once it decides. One it could not decide stays due.
func (self *MailClient) forwardIngested(ctx context.Context, message *MailMessage) (mailForwardDecision, error) {
	decision, err := self.decideForward(ctx, message)
	if err != nil {
		return decision, err
	}
	if self.store != nil && self.mayForward(message) {
		if err := self.store.Remove((&mailForwardDue{Id: message.Id}).name()); err != nil {
			self.log.Warningf("[mail]a forwarded message's due file was not removed: %v", err)
		}
	}
	return decision, nil
}

// What a try of due decides: decideForward's word on the message as the mailbox files it now, or refused for one filed
// blocked, which no reader forwards or relays. ErrEvsPathAbsent where no push filed it, or an erasure took it since.
func (self *MailClient) tryForwardDue(ctx context.Context, due *mailForwardDue) (mailForwardDecision, error) {
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return mailForwardNone, err
	}
	filed, err := view.Entry(ctx, due.Month, due.Id)
	if errors.Is(err, ErrMailViewEntryAbsent) {
		return mailForwardNone, fmt.Errorf("%w: a message due a forward is not filed", ErrEvsPathAbsent)
	}
	if err != nil {
		return mailForwardNone, err
	}
	if filed.Flags.HasLabel(MailLabelBlocked) {
		return mailForwardRefused, nil
	}
	return self.decideForward(ctx, &MailMessage{RepoId: filed.RepoId, Id: due.Id, Month: due.Month, Entry: filed.Entry})
}

// Tries again each message due whose time has come, and answers how many it settled. At most DueFailureMaxCount fail a
// pass, so an outage costs a pass a few reads whatever is due.
func (self *MailClient) passForwardDue(ctx context.Context) (int, error) {
	if self.store == nil || !self.Enabled() || self.mailWaits() {
		return 0, nil
	}
	files, err := self.store.List(mailForwardDuePrefix)
	if err != nil {
		return 0, err
	}
	settings, now := self.forwardSettings(), self.clock.Now()
	settled, failed := 0, 0
	var tryErr error
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return settled, err
		}
		if settings.DueFailureMaxCount <= failed {
			break
		}
		if !strings.HasPrefix(file.Name, mailForwardDuePrefix) {
			continue
		}
		due, err := self.readForwardDue(file.Name)
		if err != nil {
			return settled, err
		}
		if due == nil {
			if err := self.store.Remove(file.Name); err != nil {
				return settled, err
			}
			continue
		}
		if settings.DueLifetime <= now.Sub(due.Time) {
			self.log.Warningf("[mail]a message was not forwarded within %s and is in the mailbox alone", settings.DueLifetime)
			if err := self.store.Remove(file.Name); err != nil {
				return settled, err
			}
			continue
		}
		// a time that lies ahead is of a clock that ran ahead, as it was noted or as a try failed, and was set back since:
		// it counts from now
		if now.Before(due.Time) {
			due.Time = now
		}
		if now.Add(due.Wait).Before(due.NextTime) {
			due.NextTime = now
		}
		if now.Before(due.NextTime) {
			continue
		}
		testHookBarrier("mail.forward.due.before", "")
		_, err = self.tryForwardDue(ctx, due)
		testHookBarrier("mail.forward.due.after", "")
		if err == nil {
			if err := self.store.Remove(file.Name); err != nil {
				return settled, err
			}
			settled += 1
			continue
		}
		if ctx.Err() != nil {
			// the generation ended under the try, which says nothing of the message
			return settled, ctx.Err()
		}
		if errors.Is(err, ErrEvsPathAbsent) && settings.DueAbsentTimeout <= now.Sub(due.Time) {
			if err := self.store.Remove(file.Name); err != nil {
				return settled, err
			}
			continue
		}
		failed += 1
		tryErr = err
		due.Wait = min(2*due.Wait, settings.DueRetryMaxInterval)
		due.NextTime = now.Add(due.Wait)
		if err := self.putForwardDue(due); err != nil {
			return settled, err
		}
	}
	return settled, tryErr
}
