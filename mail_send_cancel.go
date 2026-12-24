//go:build !sidecar_http && !ios_extension

// Taking back internet mail that waits (§14.5, §15.7, D-SMTP-18): a phone or a browser only queues it, so a member
// with no computer running `ur` has mail that waits, and may no longer want it sent.
//
//	waits     the send's o/ entry stands, and no prover host has it: each domain is queued with no host's time on it, or
//	          deferred until its retry, and one at least is not ended. A domain some of whose recipients were delivered
//	          is not taken back, since it would read as not sent
//	cancel    one conditional write at the mailbox's holder: the o/ entry removed, and its or/ record written with
//	          cancelled at each domain that waited, held to the versions read. A host starts an entry only by its own
//	          conditional write of or/ (WriteOutcomesAtHolder, WriteOutcomes), so of a cancel and a start one alone goes
//	          through, and a cancelled send is never sent
//	after     cancelled is an end: the record stays its 30 days, a retry under the same approval finds it and queues
//	          nothing again, and no writer replaces it. What went to the network's own addresses is not taken back
//	list      WaitingSends names the sends with mail not yet ended, from o/ itself, so an app opened again after days
//	          shows what still waits (§18.5)
//	away      on Community a cancel needs the holder: while it is away nothing is taken back, ErrEvsHolderOffline
//
// A person's act alone: no tool of an agent's reaches it. Nothing here logs an address or a domain (I-13).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// standing's outcomes with each waiting domain of recipients cancelled at now, and false where a prover host has the
// send, part of a waiting domain was delivered, or nothing waits (the file header's waits row).
func smtpCancelledOutcomes(recipients []string, standing []*SmtpDomainOutcome, now time.Time) ([]*SmtpDomainOutcome, bool) {
	outcomes := []*SmtpDomainOutcome{}
	cancelled := false
	for _, recipient := range recipients {
		_, domain, ok := SplitSmtpEnvelopeAddress(recipient)
		if !ok || slices.ContainsFunc(outcomes, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain }) {
			continue
		}
		index := slices.IndexFunc(standing, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain })
		if 0 <= index {
			outcome := standing[index]
			switch outcome.Outcome {
			case SmtpOutcomeQueued:
				if !outcome.UpdateTime.IsZero() {
					return nil, false
				}
			case SmtpOutcomeDeferred:
			default:
				outcomes = append(outcomes, outcome)
				continue
			}
			if 0 < len(outcome.progress.GetDelivered()) {
				return nil, false
			}
		}
		outcomes = append(outcomes, &SmtpDomainOutcome{Domain: domain, Outcome: SmtpOutcomeCancelled, UpdateTime: now})
		cancelled = true
	}
	return outcomes, cancelled
}

// Whether a person took the send of record back, which no writer replaces.
func mailOutcomeRecordCancelled(record *protocol.MailOutcomeRecord) bool {
	return slices.ContainsFunc(record.GetOutcomes(), func(outcome *protocol.MailOutcome) bool {
		return outcome.GetOutcome() == protocol.MailOutcomeKind_MAIL_OUTCOME_CANCELLED
	})
}

// Takes back the verified entry file, whose message is message (the file header's cancel row): its outcomes, or
// ErrMailSendNotWaiting with nothing written.
func (self *mailSmtpMailbox) cancelOutbox(ctx context.Context, file *SmtpOutboxFile, message *SmtpOutboundMessage) ([]*SmtpDomainOutcome, error) {
	path, err := MailOutboxPath(file.EffectKey)
	if err != nil {
		return nil, err
	}
	outcomePath, err := MailOutcomePath(file.EffectKey)
	if err != nil {
		return nil, err
	}
	outboxVersion, err := self.outboxVersionOf(ctx, path, file)
	if err != nil {
		return nil, err
	}
	if outboxVersion == 0 {
		return nil, ErrMailSendNotWaiting
	}
	holder := mailStoreHolderOf(self.store)
	for attempt := 0; ; attempt += 1 {
		content, version, err := holder.readAtHolder(ctx, outcomePath, self.settings.OutcomeRecordMaxByteCount)
		record := &protocol.MailOutcomeRecord{}
		switch {
		case errors.Is(err, ErrEvsPathAbsent):
			version = 0
		case err != nil:
			return nil, err
		default:
			if err := proto.Unmarshal(content, record); err != nil {
				return nil, err
			}
		}
		standing, err := SmtpMailboxOutcomes(record)
		if err != nil {
			return nil, err
		}
		outcomes, ok := smtpCancelledOutcomes(message.Recipients, standing, self.clock.Now())
		if !ok {
			return nil, ErrMailSendNotWaiting
		}
		if len(record.SendId) == 0 {
			record.SendId = message.SendId.Bytes()
		}
		if record, err = SmtpMailboxOutcomeRecord(outcomes, record); err != nil {
			return nil, err
		}
		content, err = proto.MarshalOptions{Deterministic: true}.Marshal(record)
		if err != nil {
			return nil, err
		}
		if self.settings.OutcomeRecordMaxByteCount < len(content) {
			return nil, ErrMailStoreTooLarge
		}
		testHookBarrier("mail.outbox.cancel.before", "")
		_, err = holder.writeAtHolder(ctx, []*mailStoreWrite{
			{Path: path, Remove: true, IfVersion: outboxVersion},
			{Path: outcomePath, Content: content, IfVersion: version},
		})
		testHookBarrier("mail.outbox.cancel.after", "")
		switch {
		case err == nil:
			return outcomes, nil
		case mailStoreConflictOn(err, path):
			return nil, ErrMailSendNotWaiting
		case !mailStoreConflictOn(err, outcomePath) || self.settings.WriteRetryCount <= attempt:
			return nil, err
		}
		// a host moved the record: judged again as it stands now
	}
}

// See MailClient.CancelSend and the file header.
func (self *MailClient) cancelSend(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	if sendId == (Id{}) {
		return nil, fmt.Errorf("%w: no send_id", ErrMailSendInvalid)
	}
	mailbox, memberDeviceKey, err := self.sendMailbox()
	if err != nil {
		return nil, err
	}
	if pending, err := self.pendingSentResult(ctx, mailbox, sendId); err != nil {
		return nil, err
	} else if pending != nil {
		// still in this device's own queue for a holder that is away
		return nil, fmt.Errorf("%w: the send has not reached it", ErrEvsHolderOffline)
	}
	var result *SmtpSendResult
	err = mailbox.eachOutboxEntry(ctx, memberDeviceKey, func(file *SmtpOutboxFile, message *SmtpOutboundMessage) (bool, error) {
		if message.SendId != sendId {
			return true, nil
		}
		outcomes, err := mailbox.cancelOutbox(ctx, file, message)
		if err != nil {
			return false, err
		}
		result = &SmtpSendResult{EffectKey: bytes.Clone(file.EffectKey), Domains: outcomes}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	if result != nil {
		self.wakeSends()
		return result, nil
	}
	// no entry of it: ended, or no send at all
	if _, err := self.sendResult(ctx, sendId); err != nil {
		return nil, err
	}
	return nil, ErrMailSendNotWaiting
}

// Calls visit with each o/ entry a device memberDeviceKey knows signed, open until visit returns, until it answers
// false or an error, which is the answer. An entry no such device signed is passed over, and one that could not be read
// is the answer once the rest were visited.
func (self *mailSmtpMailbox) eachOutboxEntry(ctx context.Context, memberDeviceKey func(sidecarId Id) []byte,
	visit func(file *SmtpOutboxFile, message *SmtpOutboundMessage) (bool, error)) error {
	effectKeys, err := self.ListOutbox(ctx)
	if err != nil {
		return err
	}
	var unread error
	for _, effectKey := range effectKeys {
		more, err := func() (bool, error) {
			file, err := self.ReadOutbox(ctx, effectKey)
			if errors.Is(err, ErrSmtpMailboxNotFound) || errors.Is(err, ErrMailOutboxFileInvalid) {
				return true, nil
			}
			if err != nil {
				unread = err
				return true, nil
			}
			defer file.Close()
			verified, err := verifySmtpOutboxEntry(file, memberDeviceKey)
			if errors.Is(err, ErrSmtpOutboxEntryRefused) {
				return true, nil
			}
			if err != nil {
				unread = err
				return true, nil
			}
			return visit(file, verified.Message)
		}()
		if err != nil || !more {
			return err
		}
	}
	return unread
}

// See MailClient.WaitingSends and the file header's list row.
func (self *MailClient) waitingSends(ctx context.Context) ([]*MailWaitingSend, error) {
	mailbox, memberDeviceKey, err := self.sendMailbox()
	if err != nil {
		return nil, err
	}
	sends := []*MailWaitingSend{}
	err = mailbox.eachOutboxEntry(ctx, memberDeviceKey, func(file *SmtpOutboxFile, message *SmtpOutboundMessage) (bool, error) {
		if message.SendId == (Id{}) {
			// raw mail submitted to this device names no send an app could follow
			return true, nil
		}
		outcomes, err := mailbox.ReadOutcomes(ctx, file.EffectKey)
		if err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
			return false, err
		}
		if smtpOutcomesEnded(outcomes, smtpDomainCount(message.Recipients)) {
			return true, nil
		}
		send := &MailWaitingSend{SendId: message.SendId, Recipients: slices.Clone(message.Recipients), CreateTime: message.CreateTime}
		header := mailHeaderReader(file.Message)
		defer header.Close()
		if parsed, err := mail.ReadMessage(header); err == nil {
			parser := &mail.AddressParser{WordDecoder: mailWordDecoder}
			if from, err := parser.Parse(parsed.Header.Get("From")); err == nil {
				send.From = from.Address
			}
			send.Subject = mailDecodeWords(parsed.Header.Get("Subject"))
		}
		sends = append(sends, send)
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(sends, func(a *MailWaitingSend, b *MailWaitingSend) int { return b.CreateTime.Compare(a.CreateTime) })
	return sends, nil
}
