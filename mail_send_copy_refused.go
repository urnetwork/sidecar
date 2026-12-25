//go:build !sidecar_http && !ios_extension

// A send whose change the mailbox's holder never took (mail_send_copy_queue.go; I-13). The person saw the send queued, and
// the whole of it, copy, envelope and outcomes, was the change that ended, so no record of the mailbox names it: it is
// told from this device, as failed at each of its domains, and never sent again on its own.
//
//	refused  the holder's answer for good, or a change the queue gave up on: the watch's next pass keeps a small record
//	         in place of the sealed retry, then raises mail_send for the send once
//	lost     a conflict that no pass could plan again before the queue forgot it (QueueOutcomeKeep): with the holder
//	         there and no or/ record of the send, the same. A sealed retry the queue never took is dropped within that
//	         time, its Send having ended with an error or with its process
//	kept     a record stands OutcomeKeepDuration, as or/'s own do, then goes
//
// Nothing here logs an address, a domain or a send's id.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const mailSentRefusedPrefix = "send-refused/"

// One send that ended this way. Outcomes is its or/ record as the mailbox would hold it, each domain failed.
type mailSentRefused struct {
	SendId     Id        `json:"send_id"`
	EffectKey  []byte    `json:"effect_key"`
	Outcomes   []byte    `json:"outcomes"`
	RefuseTime time.Time `json:"refuse_time"`
}

// The outcomes of a change that never reached the mailbox: failed at each domain it was queued for.
func (self *mailSentChange) refusedOutcomes(now time.Time) ([]*SmtpDomainOutcome, error) {
	_, queued, err := mailDecodeSendOutcomes(self.Outcomes)
	if err != nil {
		return nil, err
	}
	failed := []*SmtpDomainOutcome{}
	for _, outcome := range queued {
		failed = append(failed, &SmtpDomainOutcome{Domain: outcome.Domain, Outcome: SmtpOutcomeFailed, UpdateTime: now})
	}
	return failed, nil
}

// Tells the sealed retry under name as failed and drops it. The record stands before the event and the event before the
// retry goes, so a crash between repeats the event and loses neither.
func (self *MailClient) endRefusedChange(name string, change *mailSentChange, binding *MailBinding) error {
	now := self.clock.Now()
	outcomes, err := change.refusedOutcomes(now)
	if err != nil {
		return err
	}
	record, err := SmtpMailboxOutcomeRecord(outcomes, &protocol.MailOutcomeRecord{SendId: change.SendId.Bytes()})
	if err != nil {
		return err
	}
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(record)
	if err != nil {
		return err
	}
	data, err := json.Marshal(&mailSentRefused{SendId: change.SendId, EffectKey: change.EffectKey, Outcomes: content, RefuseTime: now})
	if err != nil {
		return err
	}
	writer, err := self.store.Create(mailSentRefusedPrefix + change.SendId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	if binding != nil && binding.Event != nil {
		sendId := change.SendId
		binding.Event(SidecarEvent{Kind: SidecarEventMailSend, SendId: &sendId})
	}
	return self.store.Remove(name)
}

// The file header's refused row, for the sealed retry under name.
func (self *MailClient) refuseSentChange(name string, binding *MailBinding) error {
	change, message, err := self.openSentChange(name)
	if err != nil {
		return err
	}
	message.Close()
	return self.endRefusedChange(name, change, binding)
}

// The file header's lost row, for a sealed retry whose change the queue no longer keeps. The holder is asked for the
// send's record first: a change that committed while nothing here followed it left one, for OutcomeKeepDuration.
func (self *MailClient) loseSentChange(ctx context.Context, name string, store *mailEvsStore, binding *MailBinding) error {
	change, message, err := self.openSentChange(name)
	if err != nil {
		return err
	}
	message.Close()
	age := self.clock.Now().Sub(change.Time)
	if age <= store.repo.client.settings.QueueOutcomeKeep || self.outboxSettings().OutcomeKeepDuration < age {
		return self.store.Remove(name)
	}
	outcomePath, err := MailOutcomePath(change.EffectKey)
	if err != nil {
		return err
	}
	holder := &mailStoreListedAtHolder{mailStore: store}
	_, _, err = holder.Read(ctx, outcomePath, self.outboxSettings().OutcomeRecordMaxByteCount)
	switch {
	case err == nil:
		return self.store.Remove(name)
	case errors.Is(err, ErrEvsPathAbsent):
		return self.endRefusedChange(name, change, binding)
	}
	return err
}

// The record under name, nil for one that is gone or does not decode.
func (self *MailClient) readSentRefused(name string) (*mailSentRefused, error) {
	reader, err := self.store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	refused := &mailSentRefused{}
	if json.Unmarshal(data, refused) != nil || mailSentRefusedPrefix+refused.SendId.String() != name {
		return nil, nil
	}
	return refused, nil
}

// What SendResult answers for a send told as failed here, nil for any other.
func (self *MailClient) refusedSentResult(sendId Id) (*SmtpSendResult, error) {
	refused, err := self.readSentRefused(mailSentRefusedPrefix + sendId.String())
	if err != nil || refused == nil {
		return nil, err
	}
	_, outcomes, err := mailDecodeSendOutcomes(refused.Outcomes)
	if err != nil {
		return nil, err
	}
	return &SmtpSendResult{EffectKey: refused.EffectKey, Domains: outcomes}, nil
}

// The sends this device alone can tell of: those whose change waits in its queue and those it told as failed.
func (self *MailClient) pendingSendIds() ([]Id, error) {
	sendIds := []Id{}
	files, err := self.store.List(mailSentChangePrefix)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if sendId, ok := mailSentChangeSendId(file.Name); ok && !slices.Contains(sendIds, sendId) {
			sendIds = append(sendIds, sendId)
		}
	}
	if files, err = self.store.List(mailSentRefusedPrefix); err != nil {
		return nil, err
	}
	for _, file := range files {
		if sendId, err := ParseId(strings.TrimPrefix(file.Name, mailSentRefusedPrefix)); err == nil && !slices.Contains(sendIds, sendId) {
			sendIds = append(sendIds, sendId)
		}
	}
	return sendIds, nil
}

// Drops each record past OutcomeKeepDuration, and one that does not decode, which tells nothing.
func (self *MailClient) sweepSentRefused() error {
	files, err := self.store.List(mailSentRefusedPrefix)
	if err != nil {
		return err
	}
	cutoff := self.clock.Now().Add(-self.outboxSettings().OutcomeKeepDuration)
	for _, file := range files {
		refused, err := self.readSentRefused(file.Name)
		if err != nil {
			return err
		}
		if refused != nil && !refused.RefuseTime.Before(cutoff) {
			continue
		}
		if err := self.store.Remove(file.Name); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return err
		}
	}
	return nil
}
