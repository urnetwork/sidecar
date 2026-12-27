//go:build !sidecar_http && !ios_extension

// One internet send to a Community mailbox held elsewhere (QD-1897). The copy, signed envelope and initial
// outcomes share one push. A holder rejecting a stale segment therefore sees no envelope. The mail send watch
// replans just those segments on a conflict, reusing the original bytes and authorization.
//
// EVS drops a conflicted entry's chunks. Before making a change deliverable, keep the original message and the
// signed header in one sealed file beside the send checkpoint. The watch takes nothing from a partial read.
// A crash before EVS published the change leaves an orphan, never authority to create a new send. A lost
// acknowledgement after a retry is covered by the create-only histories of m/, o/ and or/.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const mailSentChangePrefix = "send-copies/"

// The small header of a sealed retry. The original message follows it, streamed and bounded separately.
// Signed covers the message after Bcc removal, which the retry checks before using that same signature.
type mailSentChange struct {
	NetworkId     Id               `json:"network_id"`
	SidecarId     Id               `json:"sidecar_id"`
	MailboxId     Id               `json:"mailbox_id"`
	QueueId       Id               `json:"queue_id"`
	Source        evsCacheStoreRef `json:"source"`
	SendId        Id               `json:"send_id"`
	From          string           `json:"from"`
	Time          time.Time        `json:"time"`
	EffectKey     []byte           `json:"effect_key"`
	Signed        []byte           `json:"signed"`
	Outcomes      []byte           `json:"outcomes"`
	MessageSha256 []byte           `json:"message_sha256"`
}

// The initial or/ record. A zero update time means no prover has claimed the entry, so the holder can
// grant a first claim immediately.
func mailSentQueuedOutcomes(args *MailOutboxQueueArgs) ([]byte, error) {
	queued := []*SmtpDomainOutcome{}
	for _, recipient := range args.Recipients {
		_, domain, ok := SplitSmtpEnvelopeAddress(recipient)
		if !ok {
			return nil, ErrMailOutboxInvalid
		}
		if !slices.ContainsFunc(queued, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain }) {
			queued = append(queued, &SmtpDomainOutcome{Domain: domain, Outcome: SmtpOutcomeQueued})
		}
	}
	record := &protocol.MailOutcomeRecord{}
	if sendId, ok := mailOutboxSendIdOfSource(args.Source); ok {
		record.SendId = sendId.Bytes()
	}
	record, err := SmtpMailboxOutcomeRecord(queued, record)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(record)
}

// Runs after standing and the receipt check. No other writer sees this store's queue hook.
func (self *MailOutbox) writeSentCopy(ctx context.Context, sent *mailSendCopy, args *MailOutboxQueueArgs, signed []byte) error {
	outcomes, err := mailSentQueuedOutcomes(args)
	if err != nil {
		return err
	}
	if self.settings.OutcomeRecordMaxByteCount < len(outcomes) {
		return ErrMailStoreTooLarge
	}
	client := self.client
	change := &mailSentChange{
		NetworkId: client.networkId, SidecarId: client.sidecarId, MailboxId: sent.mailboxId,
		SendId: sent.sendId, From: sent.fromAddress, Time: sent.now, EffectKey: args.EffectKey,
		Signed: signed, Outcomes: outcomes,
	}
	store := *self.store.(*mailEvsStore)
	store.beforeQueue = func(queueId Id, source evsCacheStoreRef) error {
		change.QueueId, change.Source = queueId, source
		sum, err := mailSourceSha256(args.Source)
		if err != nil {
			return err
		}
		change.MessageSha256 = sum
		return client.sealSentChange(change, sent.message)
	}
	if err := client.pushSentChange(ctx, &store, change, sent.message, args.Source); err != nil {
		return fmt.Errorf("%w: %w", ErrMailSendCopyFailed, err)
	}
	return nil
}

// The only write, on both the first attempt and a conflict retry.
func (self *MailClient) pushSentChange(ctx context.Context, store mailStore, change *mailSentChange, message, sendable BlobSource) error {
	entryPath, err := MailOutboxPath(change.EffectKey)
	if err != nil {
		return err
	}
	outcomePath, _ := MailOutcomePath(change.EffectKey)
	content := BlobConcat(bytes.NewReader(mailOutboxFilePrefix(change.Signed)), sendable)
	return self.keepSentCopy(ctx, store, change.SendId, message, nil, change.From, change.Time, false, nil,
		&mailStoreWrite{Path: entryPath, Source: content, CreateOnce: true},
		&mailStoreWrite{Path: outcomePath, Content: change.Outcomes, CreateOnce: true})
}

// The random send id makes queued results discoverable without listing o/ or or/ from a cache.
func (self *mailSentChange) name() string {
	return mailSentChangePrefix + self.SendId.String() + "/" + self.QueueId.String()
}

// A checkpoint's metadata and the two bounded records in JSON's base64 representation.
func (self *MailClient) sentChangeHeaderLimit() int64 {
	settings := self.outboxSettings()
	return int64(self.sendSettings().CheckpointMaxByteCount) + 2*(int64(settings.OutboxSignedMaxByteCount)+int64(settings.OutcomeRecordMaxByteCount))
}

// Commit before the EVS waiting record. The queue holds its own lock until that record stands or staging fails.
func (self *MailClient) sealSentChange(change *mailSentChange, message BlobSource) error {
	header, err := json.Marshal(change)
	if err != nil {
		return err
	}
	if self.sentChangeHeaderLimit() < int64(len(header)) || int64(self.sendSettings().MessageMaxByteCount) < message.Size() {
		return ErrMailStoreTooLarge
	}
	writer, err := self.store.Create(change.name())
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := binary.Write(writer, binary.BigEndian, uint64(len(header))); err != nil {
		return err
	}
	if _, err := writer.Write(header); err != nil {
		return err
	}
	reader := NewBlobReader(message)
	defer reader.Close()
	if _, err := io.Copy(writer, reader); err != nil {
		return err
	}
	return writer.Commit()
}

// Authenticates the entire file. The caller closes the message.
func (self *MailClient) openSentChange(name string) (*mailSentChange, *Blob, error) {
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	var size uint64
	if err := binary.Read(reader, binary.BigEndian, &size); err != nil || uint64(self.sentChangeHeaderLimit()) < size {
		return nil, nil, ErrSidecarStoreFailed
	}
	header := make([]byte, size)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, nil, err
	}
	change := &mailSentChange{}
	settings := self.outboxSettings()
	if json.Unmarshal(header, change) != nil || change.name() != name ||
		change.NetworkId != self.networkId || change.SidecarId != self.sidecarId ||
		len(change.EffectKey) != mailEffectKeyByteCount || settings.OutboxSignedMaxByteCount < len(change.Signed) ||
		settings.OutcomeRecordMaxByteCount < len(change.Outcomes) {
		return nil, nil, ErrSidecarStoreFailed
	}
	message, err := CopyToBlob(self.store, self.newBlobBudget(), reader, int64(self.sendSettings().MessageMaxByteCount))
	if err != nil {
		return nil, nil, err
	}
	return change, message, nil
}

// The EVS state beside a sealed retry. A stale filename alone authorizes no work.
func (self *mailEvsStore) sentChangeEntry(name string) (*EvsQueueEntry, error) {
	_, text, ok := strings.Cut(strings.TrimPrefix(name, mailSentChangePrefix), "/")
	queueId, err := ParseId(text)
	if !ok || err != nil {
		return nil, ErrSidecarStoreFailed
	}
	entry, found, err := self.repo.client.QueueEntry(queueId)
	if err != nil || !found {
		return nil, err
	}
	if entry.Kind != EvsQueueKindFile || entry.RepoId != self.repo.repoId ||
		!bytes.Equal(evsQueueRefName(entry.RefName), evsQueueRefName(self.refName)) {
		return nil, ErrMailSendUncertain
	}
	return entry, nil
}

// A composing device can name its own pending send without a holder listing. Check the queued record at
// this queue id. Between a conflict and replanning, use the sealed record only after authenticating it all.
func (self *MailClient) pendingSentResult(ctx context.Context, mailbox *mailSmtpMailbox, sendId Id) (*SmtpSendResult, error) {
	store, ok := mailbox.store.(*mailEvsStore)
	if !ok {
		return nil, nil
	}
	files, err := self.store.List(mailSentChangePrefix + sendId.String() + "/")
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		entry, err := store.sentChangeEntry(file.Name)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			continue
		}
		switch entry.State {
		case EvsQueueWaiting:
			for _, path := range entry.Paths {
				if !strings.HasPrefix(path, mailOutcomeFamily+"/") {
					continue
				}
				_, suffix, _ := strings.Cut(path, "/")
				_, name, _ := strings.Cut(suffix, "/")
				key, err := evsTokenEncoding.DecodeString(name)
				if err != nil {
					return nil, err
				}
				content, version, err := mailOutboxStore(store).Read(ctx, path, mailbox.settings.OutcomeRecordMaxByteCount)
				if err != nil {
					return nil, err
				}
				if version == mailQueuedVersion(entry.QueueId) {
					named, outcomes, err := mailDecodeSendOutcomes(content)
					if err != nil {
						return nil, err
					}
					if named == sendId {
						return &SmtpSendResult{EffectKey: key, Domains: outcomes}, nil
					}
				}
			}
		case EvsQueueConflict, EvsQueueRefused:
			change, message, err := self.openSentChange(file.Name)
			if errors.Is(err, ErrSidecarStoreAbsent) {
				continue
			}
			if err != nil {
				return nil, err
			}
			message.Close()
			named, outcomes, err := mailDecodeSendOutcomes(change.Outcomes)
			if err == nil && entry.State == EvsQueueRefused {
				outcomes, err = change.refusedOutcomes(self.clock.Now())
			}
			if err != nil {
				return nil, err
			}
			if named == sendId {
				return &SmtpSendResult{EffectKey: change.EffectKey, Domains: outcomes}, nil
			}
		}
	}
	return self.refusedSentResult(sendId)
}

// One pass of the existing send watch, including the first pass after a restart. Keep transient failures
// for the next wake. A permanent refusal or a lost waiting record must never be retried as a conflict: it is
// told as failed (mail_send_copy_refused.go).
func (self *MailClient) followSentChanges(ctx context.Context) error {
	if err := self.sweepSentRefused(); err != nil {
		return err
	}
	files, err := self.store.List(mailSentChangePrefix)
	if err != nil || len(files) == 0 {
		return err
	}
	binding, parts, err := self.bound()
	if err != nil {
		return err
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return err
	}
	store, ok := mailOutboxStore(parts.store(mailboxId)).(*mailEvsStore)
	if !ok {
		return ErrMailUnbound
	}
	var passErr error
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, err := store.sentChangeEntry(file.Name)
		switch {
		case err != nil:
		case entry != nil && entry.State == EvsQueueRefused && entry.Kept:
			// the person decides about it (evs_queue_again.go), and a try of it may meet a conflict that this plans again
		case entry == nil:
			err = self.loseSentChange(ctx, file.Name, store, binding)
		case entry.State == EvsQueueRefused:
			err = self.refuseSentChange(file.Name, binding)
		case entry.State == EvsQueueCommitted:
			err = self.store.Remove(file.Name)
		case entry.State == EvsQueueConflict:
			err = self.retrySentChange(ctx, file.Name, mailboxId, store, binding, parts)
		}
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) && passErr == nil {
			passErr = err
		}
	}
	return passErr
}

// Reuse the original effect key, envelope signature, approval deadline and message. The only mutable
// material is the two segments whose current versions the holder must accept. The gate is never spent again.
func (self *MailClient) retrySentChange(ctx context.Context, name string, mailboxId Id, store *mailEvsStore, binding *MailBinding, parts mailClientParts) error {
	change, message, err := self.openSentChange(name)
	if err != nil {
		return err
	}
	defer message.Close()
	release, _ := self.trySendUse(mailSendCheckpointName(change.EffectKey))
	if release == nil {
		return nil
	}
	defer release()
	client := store.repo.client
	ctx, endpoint := client.http.withQueueEndpoint(ctx)
	source, err := client.queueSource(endpoint)
	if err != nil || !source.sameStore(change.Source) || mailboxId != change.MailboxId {
		return ErrMailSendUncertain
	}
	authority := MailSendAuthority(&MailSendAclAuthority{Engine: binding.Engine, Clock: self.clock})
	if sendParts, ok := parts.(mailSendParts); ok {
		authority = sendParts.sendAuthority()
	}
	if self.mailWaits() || !authority.Writes(self.sidecarId, mailboxId) || binding.Standing == nil {
		return ErrMailOutboxWaits
	}
	standing, err := binding.Standing(ctx)
	if err != nil || !mailOutboxStandingAllows(standing) {
		return ErrMailOutboxStanding
	}
	// A prior replay can have committed just before the process stopped. Even a completed and removed
	// o/ entry still has its or/ record. Never replace another claimant's record.
	holder := &mailStoreListedAtHolder{mailStore: store}
	outcomePath, _ := MailOutcomePath(change.EffectKey)
	content, _, err := holder.Read(ctx, outcomePath, self.outboxSettings().OutcomeRecordMaxByteCount)
	if err == nil {
		named, _, err := mailDecodeSendOutcomes(content)
		original, _, originalErr := mailDecodeSendOutcomes(change.Outcomes)
		if err != nil || originalErr != nil || named != original {
			return ErrMailSendUncertain
		}
		return self.store.Remove(name)
	}
	if !errors.Is(err, ErrEvsPathAbsent) {
		return err
	}
	sendable, err := mailSendStripBcc(message)
	if err != nil {
		return err
	}
	sum, err := mailSourceSha256(sendable)
	if err != nil || !bytes.Equal(sum, change.MessageSha256) {
		return ErrSidecarStoreFailed
	}
	if err := self.pushSentChange(ctx, holder, change, message, sendable); err != nil {
		return err
	}
	return self.store.Remove(name)
}
