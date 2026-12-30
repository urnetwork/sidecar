//go:build !sidecar_http && !ios_extension

// A message that the person took back goes again only after a new yes of theirs, also where its recipients are approved
// already (owner decisions 280 and 1562): the approval of a recipient (mail_approved.go) lets new mail to them pass, not
// what the person stopped. Beside it, a send that waited for its own yes asks anew by mail_send_stands.go.
//
//	where     each place that lets a mail go at once by an approved recipient, and §16.6's gate for every other way: a
//	          template's uses, a schedule and an older approval (SidecarEffectTakenBack). A paired device asks its receiver
//	who       an agent, a Go app, a program, or a caller nobody can tell. The person's own press (person_start.go) goes, and
//	          so does a submission, whose message names no send that anybody could take back
//	what      exactly the same mail: under the first one's Message-ID and time, the draft makes the bytes of its sent copy.
//	          So another text, subject, From, To, Cc or file is another mail and goes at once. A copy names no Bcc that
//	          another one at the same domains would differ by, so that asks too
//	from      no list of its own: the member's or/ records, where a cancel stays its 30 days, whichever of their devices
//	          made it, and the sent copy in m/. Only a record of the same domains is looked at closer, and one that this
//	          device's send watch saw ended is not read again
//	until     the same mail was sent again after it was taken back, by the person or with their yes, and has a record. While
//	          that one still waits for a prover host, the gate answers with it, or asks
//	unknown   asks: a record that doesn't read, and a cancelled one of the same domains whose copy is gone, doesn't read or
//	          can't be compared. A record that only the holder has while it is away is passed over: its absence would
//	          hold up all mail
//
// Nothing here logs an address, a domain or a send's id (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"slices"
	"time"
)

// The member's or/ records as a send reads them: the family at the holder, which shows this device what changed there, and
// the rest as any read does. Away from the holder it is what this device has.
type mailTakenBackStore struct {
	mailStore
	mailStoreAtHolder
}

// See mailStoreAtHolder.
func (self *mailTakenBackStore) listAtHolder(ctx context.Context, directory string) ([]string, error) {
	if directory == mailOutcomeFamily {
		if names, err := self.mailStoreAtHolder.listAtHolder(ctx, directory); !SmtpMailboxHolderAway(err) {
			return names, err
		}
	}
	return self.List(ctx, directory)
}

// One send of the member's as its or/ record names it.
type mailTakenBackSend struct {
	effectKey []byte
	sendId    Id
}

// Whether draft, as plan sends it, is a message that the person took back and that wasn't sent since, or nobody can tell
// (see the file header), and when it was taken back, the zero time where that isn't known.
func (self *MailClient) sendTakenBackAt(ctx context.Context, plan *mailSendPlan, draft *MailSendArgs) (bool, time.Time) {
	domains := mailRecipientDomains(plan.outsideRecipients())
	if draft == nil || len(domains) == 0 || personStartsKind(ctx, SidecarActionMail) {
		return false, time.Time{}
	}
	mailbox, _, err := self.sendMailbox()
	if errors.Is(err, ErrMailNoMailbox) {
		// it keeps no send that anybody could take back
		return false, time.Time{}
	}
	if err != nil {
		return true, time.Time{}
	}
	mailbox.store = &mailTakenBackStore{mailStore: mailbox.store, mailStoreAtHolder: mailStoreHolderOf(mailbox.store)}
	same := &mailTakenBackSame{client: self, plan: plan, content: &mailSendContent{draft: mailSendCopyArgs(draft)}, store: mailbox.store}

	seen := self.openTakenBackSeen()
	defer seen.close()
	others := []*mailTakenBackSend{}
	takenBack, undated := time.Time{}, false
	err = mailbox.eachSharded(ctx, mailOutcomeFamily, mailEffectKeyByteCount, func(shard string, effectKeys [][]byte) error {
		for _, effectKey := range effectKeys {
			if known := seen.at(shard + "/" + mailBinaryName(effectKey)); known != nil {
				names, ended := known.endedAt(domains)
				if !names {
					continue
				}
				if ended {
					others = append(others, &mailTakenBackSend{effectKey: effectKey, sendId: known.SendId})
					continue
				}
			}
			sendId, outcomes, err := mailbox.ReadSendOutcomes(ctx, effectKey)
			if errors.Is(err, ErrSmtpMailboxNotFound) || SmtpMailboxHolderAway(err) {
				continue
			}
			if err != nil {
				return err
			}
			if sendId == (Id{}) || !mailTakenBackDomains(outcomes, domains) {
				continue
			}
			send := &mailTakenBackSend{effectKey: effectKey, sendId: sendId}
			cancelledAt := slices.IndexFunc(outcomes, func(outcome *SmtpDomainOutcome) bool { return outcome.Outcome == SmtpOutcomeCancelled })
			if cancelledAt < 0 {
				others = append(others, send)
				continue
			}
			// one act takes back every domain that waited
			cancelled, last := outcomes[cancelledAt].UpdateTime, outcomes[cancelledAt].UpdateTime
			if cancelled.IsZero() {
				last = self.clock.Now()
			} else if !takenBack.Before(cancelled) {
				continue
			}
			// it was made before it was taken back, in that month or the one before. One that can't be compared may be it
			if made, err := same.madeAt(ctx, send, last.AddDate(0, 0, -mailTakenBackWaitDays), last); err != nil || !made.IsZero() {
				takenBack, undated = cancelled, undated || cancelled.IsZero()
			}
		}
		return nil
	})
	if err != nil || undated {
		return true, time.Time{}
	}
	if takenBack.IsZero() {
		return false, time.Time{}
	}
	for _, send := range others {
		// one that can't be told doesn't undo it
		if made, err := same.madeAt(ctx, send, takenBack, self.clock.Now()); err == nil && made.After(takenBack) {
			return false, time.Time{}
		}
	}
	return true, takenBack
}

// The longest that a message waits before it is taken back: more than its retries last (SmtpSenderSettings).
const mailTakenBackWaitDays = 20

// Whether the outcomes are of a message to exactly domains.
func mailTakenBackDomains(outcomes []*SmtpDomainOutcome, domains []string) bool {
	if len(outcomes) != len(domains) {
		return false
	}
	return !slices.ContainsFunc(outcomes, func(outcome *SmtpDomainOutcome) bool { return !slices.Contains(domains, outcome.Domain) })
}

// What the send watch last read of a record, for a message to domains: names, whether it may be one to them, since a
// record never loses a domain; ended, whether each ended there with none cancelled, which no later write changes.
func (self *mailSendWatchRecord) endedAt(domains []string) (names bool, ended bool) {
	ended = len(self.Outcomes) == len(domains)
	for _, outcome := range self.Outcomes {
		if !slices.Contains(domains, outcome.Domain) {
			return false, false
		}
		switch SmtpOutcomeKind(outcome.Outcome) {
		case SmtpOutcomeSent, SmtpOutcomeRefused, SmtpOutcomeTooLarge, SmtpOutcomeTlsRefused, SmtpOutcomeFailed, SmtpOutcomeUnconfirmed:
		default:
			ended = false
		}
	}
	return true, ended
}

// The send watch's last read beside a walk of or/ in the same order. Empty where this device has none, or none that reads.
type mailTakenBackSeen struct {
	run    *mailSendWatchRun
	key    string
	record *mailSendWatchRecord
}

// Opens the newest saved run of taken-back messages at its first record.
func (self *MailClient) openTakenBackSeen() *mailTakenBackSeen {
	seen := &mailTakenBackSeen{}
	if name := self.sendWatchState().lastReadName(); name != "" {
		if run, err := openMailSendWatchRun(self.store, name); err == nil {
			seen.run = run
		}
	}
	seen.advance()
	return seen
}

// Moves to the next taken-back message, closing the run when there is none or it can't be read.
func (self *mailTakenBackSeen) advance() {
	self.key, self.record = "", nil
	if self.run == nil {
		return
	}
	key, record, ok, err := self.run.next()
	if err != nil || !ok {
		self.close()
		return
	}
	self.key, self.record = key, record
}

// The record that the watch read under key, nil for none. Each key is past the one before.
func (self *mailTakenBackSeen) at(key string) *mailSendWatchRecord {
	for self.record != nil && self.key < key {
		self.advance()
	}
	if self.record == nil || self.key != key {
		return nil
	}
	return self.record
}

// Closes the saved run.
func (self *mailTakenBackSeen) close() {
	self.run.close()
	self.run = nil
}

// A draft held against the sent copies in the member's mailbox.
type mailTakenBackSame struct {
	client  *MailClient
	plan    *mailSendPlan
	content *mailSendContent
	store   mailStore
}

// When send was made, where its copy is the draft's very mail, and the zero time where it is another. The copy is looked
// for in the months from first to last. ErrEvsPathAbsent where none stands, and any error says that nobody can tell.
func (self *mailTakenBackSame) madeAt(ctx context.Context, send *mailTakenBackSend, first time.Time, last time.Time) (time.Time, error) {
	copied, err := (*Blob)(nil), error(ErrEvsPathAbsent)
	firstMonth := MailYearMonthOf(uint64(max(first.UnixMilli(), 0)))
	for month := MailYearMonthOf(uint64(max(last.UnixMilli(), 0))); firstMonth <= month && errors.Is(err, ErrEvsPathAbsent); {
		copied, _, err = self.store.ReadBlob(ctx, MailMessagePath(month, send.sendId), int64(self.client.settings.ReadMaxByteCount))
		month = MailYearMonthOf(uint64(max(time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.UTC).UnixMilli()-1, 0)))
	}
	if err != nil {
		return time.Time{}, err
	}
	defer copied.Close()
	header := mailHeaderReader(copied)
	defer header.Close()
	parsed, err := mail.ReadMessage(header)
	if err != nil {
		return time.Time{}, err
	}
	made, err := parsed.Header.Date()
	if err != nil {
		return time.Time{}, err
	}

	budget := self.client.newBlobBudget()
	messageId := MailOutboxMessageId(send.sendId, self.plan.fromDomain)
	message, err := self.content.message(self.client, self.plan, messageId, made, budget)
	if err != nil {
		return time.Time{}, err
	}
	defer message.Close()
	if self.plan.burnerLabel != "" {
		ruled, err := writeBlob(self.client.store, budget, func(writer *BlobWriter) error {
			return self.client.burnerHeaders().ApplyTo(writer, message, &MailBurnerHeadersArgs{MessageId: messageId, Now: made,
				Boundary: func(index int) string { return mailSendBoundary(send.effectKey, index) }})
		})
		if err != nil {
			return time.Time{}, err
		}
		defer ruled.Close()
		message = ruled
	}
	if message.Size() != copied.Size() {
		return time.Time{}, nil
	}
	sum, err := mailSourceSha256(message)
	if err != nil {
		return time.Time{}, err
	}
	copiedSum, err := mailSourceSha256(copied)
	if err != nil {
		return time.Time{}, err
	}
	if !bytes.Equal(sum, copiedSum) {
		return time.Time{}, nil
	}
	return made, nil
}
