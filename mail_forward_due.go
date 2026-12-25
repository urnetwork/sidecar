//go:build !sidecar_http && !ios_extension

// The forwards and relays still due (§15.10's forwarding; MAIL-M9-04). Ingest offers a message for forwarding once, on
// the reader whose push wrote it, and consumes its deposit: a standing that did not read then, an api or a store away, a
// lost answer to the push or a restart would leave a message the member had asked to have forwarded in the mailbox alone,
// with no word to anybody. So the reader keeps it due in its sealed store:
//
//	noted     before the push that writes it, each new message to a burner or a reverse alias of this network, with what
//	          considerForward judges it by: its repo, id, month, address, spam score and DMARC verdict as sealed
//	settled   once considerForward decides, whichever way: forwarded, relayed, refused or none. Its effect key is the
//	          message's own, so a retry after a queue that did commit finds that entry, and nothing goes twice
//	retried   by the mail component's pass, DueRetryInterval after the try that failed, doubling up to DueRetryMaxInterval
//	ended     DueLifetime after it was noted, §14.4's 5 days, with a line in the log; a message whose push never committed
//	          is let go DueAbsentTimeout after it, since its deposit stands and notes it again
//
// A due file holds an address and is sealed with the rest of the client's store. Nothing here logs one (I-13).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The sealed store's files of the messages due, each named by its message's id.
const mailForwardDuePrefix = "forward-due/"

// One message due, as this device keeps it.
type mailForwardDue struct {
	RepoId    Id                    `json:"repo_id"`
	Id        Id                    `json:"id"`
	Month     MailYearMonth         `json:"month"`
	Address   string                `json:"address"`
	SpamScore uint32                `json:"spam_score,omitempty"`
	Dmarc     protocol.DmarcVerdict `json:"dmarc,omitempty"`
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

// The message considerForward judges, as ingest gave it.
func (self *mailForwardDue) message() *MailMessage {
	return &MailMessage{
		RepoId: self.RepoId, Id: self.Id, Month: self.Month,
		Entry: &protocol.IndexEntry{
			Id: self.Id.Bytes(), Address: self.Address, SpamScore: self.SpamScore,
			AuthResults: &protocol.MailAuthResults{Dmarc: self.Dmarc},
		},
	}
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
	err := self.putForwardDue(&mailForwardDue{
		RepoId: message.RepoId, Id: message.Id, Month: message.Month, Address: message.Entry.GetAddress(),
		SpamScore: message.Entry.GetSpamScore(), Dmarc: message.Entry.GetAuthResults().GetDmarc(),
		Time: now, NextTime: now.Add(wait), Wait: wait,
	})
	if err != nil {
		self.log.Warningf("[mail]a message to forward was not kept due: %v", err)
	}
}

// Writes due's file whole, replacing one before.
func (self *MailClient) putForwardDue(due *mailForwardDue) error {
	data, err := json.Marshal(due)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(due.name())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// The message name's file keeps due, nil for one that does not decode, which no try can use.
func (self *MailClient) readForwardDue(name string) (*mailForwardDue, error) {
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	due := &mailForwardDue{}
	if json.Unmarshal(data, due) != nil || due.Id == (Id{}) || due.name() != name || due.Address == "" || due.Time.IsZero() {
		return nil, nil
	}
	return due, nil
}

// considerForward for a message ingest wrote, its due file gone once it decides. One it could not decide stays due.
func (self *MailClient) forwardIngested(ctx context.Context, message *MailMessage) (mailForwardDecision, error) {
	decision, err := self.considerForward(ctx, message)
	if errors.Is(err, ErrMailOutboxInvalid) {
		// no host could ever send it, such as a reply to a sender whose address no RCPT carries: tried once, for good
		decision, err = mailForwardRefused, nil
	}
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
		if errors.Is(err, ErrSidecarStoreAbsent) {
			// settled since the list, by the ingest that wrote it
			continue
		}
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
		if now.Before(due.NextTime) {
			continue
		}
		testHookBarrier("mail.forward.due.before", "")
		_, err = self.forwardIngested(ctx, due.message())
		testHookBarrier("mail.forward.due.after", "")
		if err == nil {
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
