//go:build !sidecar_http && !ios_extension

// mailSmtpMailbox, the real SmtpMailbox (§15.7, §15.10; R-MAIL-1, R-MAIL-12, D-MAIL-5, X7; MAIL-M9-02): the sender's
// one way into a member's mailbox, over the mailbox's file-mode ref by path (mailStore) and its deposit, so SMTP
// builds no mailbox path itself and a path's <h> shard and its sealing stay MAIL's (smtp_mailbox.go).
//
//	o/       o/<h>/<effect_key>: u32be(length) ‖ Signed ‖ the message (plan-SMTP-wire-gaps#4), which MailOutbox.Queue
//	         writes, created only if absent; here it is listed, read back into a blob, its Signed taken whole and its
//	         message handed on as a view of the blob, never held whole (R-EVS-14, owner decision 815), and removed at
//	         the version it was read at, its content unread. A file whose length runs past its end, or names a Signed
//	         past OutboxSignedMaxByteCount, reads as no entry of this format and is refused, never handed on in part
//	or/      or/<h>/<effect_key>: MailOutcomeRecord, replaced at each write, its last writer winning over the version
//	         it read; a write racing another reads again, at most WriteRetryCount times. An outcome the wire cannot
//	         carry is refused before anything is written. The record names its send (send_id, QD-1122): the write
//	         that creates it reads the send from its o/ entry's Message-ID (MailOutboxSendIdOf), once, and every
//	         later write keeps the send_id the record holds, so the record names its send after the entry is gone.
//	         A record created with no entry, or one whose message names no send of that form, names none, and is
//	         read as before (ReadSendOutcomes, which MailClient.SendResult reads by)
//	p/       p/<sidecar_id>: MailProverRecord, rewritten as or/ is
//	dsn      a DSN goes to this mailbox as a deposit by this device: a same-network trailer naming the null reverse path,
//	         as RFC 3464's DSNs come, and one recipient, the DSN's To where it names one, else the mailbox's bounce
//	         address, so ingest files it as received mail. Its signer may not send as mailer-daemon, so it reads as
//	         outside mail, untrusted, as a DSN from any MX does
//
//	holder   on Community, where another device holds the mailbox's store (D-SMTP-24; owner decision 816), the store is
//	         the outbox's (mail_store.go's write, read and holder rows): its writes wait in the write queue while the
//	         holder is away, and WriteOutcomesAtHolder reads or/ at the holder and writes it there, held to that read,
//	         or answers ErrSmtpMailboxHolderAway, or ErrSmtpMailboxNotTaken where take refuses the holder's record or
//	         another host's write moved it first. ListQueuedOutbox names only queued o/ entries that do not depend
//	         on a copy in the same change (QD-1897). An or/
//	         read the holder cannot answer, for an entry whose o/ only the device's queue holds, reads as no record: none
//	         but this device's own can stand for it. WriteOutcomes joins that record to the entry's o/ change while the
//	         change waits (mail_store.go's join row), so the holder takes the entry and the record in one push (QD-1885)
//
// Listing a family reads its 256 <h> directories as they stand, so a pass costs one List a shard that holds an entry.
// Names are effect keys and sidecar ids in lowercase base32 (mail_paths.go), and a name of any other shape is passed
// over. Nothing here logs a path, an address or a byte of a message (I-13). Safe for concurrent use.
//
// Off the sidecar_http leg, as SmtpMailbox is (§18.10).

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	_ SmtpMailbox           = (*mailSmtpMailbox)(nil)
	_ SmtpHolderMailbox     = (*mailSmtpMailbox)(nil)
	_ MailSendOutcomeReader = (*mailSmtpMailbox)(nil)
)

// What reads or/ beside SmtpMailbox: each record with the send it names (the file header's or/ row), which a send's
// result by its send_id reads (MailClient.SendResult). mailSmtpMailbox has it, and so does sidecartest.FakeSmtpMailbox,
// which RunSmtpMailboxSuite holds to the same promise.
type MailSendOutcomeReader interface {
	// One or/ record's send and outcomes: the zero Id for a record that names no send, and ErrSmtpMailboxNotFound
	// where no record stands.
	ReadSendOutcomes(ctx context.Context, effectKey []byte) (Id, []*SmtpDomainOutcome, error)
}

var (
	// An o/ file that is not u32be(length) ‖ Signed ‖ message within the outbox's bounds.
	ErrMailOutboxFileInvalid = errors.New("mail outbox: an entry not of its format")
	// A DSN with no bytes, or none that parse as a message.
	ErrMailOutboxDsnInvalid = errors.New("mail outbox: a dsn that is no message")
)

// An o/ file's bytes: u32be(len(signed)) ‖ signed ‖ message.
func mailOutboxFileBytes(signed []byte, message []byte) []byte {
	return append(mailOutboxFilePrefix(signed), message...)
}

// What leads an o/ file's message: u32be(len(signed)) ‖ signed.
func mailOutboxFilePrefix(signed []byte) []byte {
	prefix := make([]byte, 0, mailOutboxLengthByteCount+len(signed))
	prefix = binary.BigEndian.AppendUint32(prefix, uint32(len(signed)))
	return append(prefix, signed...)
}

// Where an o/ file's message begins, after its Signed.
func mailOutboxMessageOffset(content *Blob) (int64, error) {
	length := [mailOutboxLengthByteCount]byte{}
	if read, _ := content.ReadAt(length[:], 0); read != len(length) {
		return 0, ErrMailOutboxFileInvalid
	}
	offset := mailOutboxLengthByteCount + int64(binary.BigEndian.Uint32(length[:]))
	if content.Size() < offset {
		return 0, ErrMailOutboxFileInvalid
	}
	return offset, nil
}

// An o/ file taken apart from the blob it was read into at version, not verified: its Signed whole, at most
// OutboxSignedMaxByteCount, and its message a view of content, which the file's Close closes. ErrMailOutboxFileInvalid,
// content closed, where it is not of its format within settings.
func mailOutboxFileOf(effectKey []byte, content *Blob, version uint64, settings *MailOutboxSettings) (*SmtpOutboxFile, error) {
	length := [mailOutboxLengthByteCount]byte{}
	if read, _ := content.ReadAt(length[:], 0); read != len(length) {
		content.Close()
		return nil, ErrMailOutboxFileInvalid
	}
	signedByteCount := int64(binary.BigEndian.Uint32(length[:]))
	rest := content.Size() - mailOutboxLengthByteCount
	if signedByteCount == 0 || int64(settings.OutboxSignedMaxByteCount) < signedByteCount || rest < signedByteCount {
		content.Close()
		return nil, ErrMailOutboxFileInvalid
	}
	signed := make([]byte, signedByteCount)
	if read, err := content.ReadAt(signed, mailOutboxLengthByteCount); read != len(signed) {
		content.Close()
		if err == nil || errors.Is(err, io.EOF) {
			err = ErrMailOutboxFileInvalid
		}
		return nil, err
	}
	messageAt := mailOutboxLengthByteCount + signedByteCount
	return &SmtpOutboxFile{
		EffectKey: bytes.Clone(effectKey),
		Signed:    signed,
		Message:   BlobSection(content, messageAt, content.Size()-messageAt),
		version:   version,
		release:   func() { content.Close() },
	}, nil
}

// See the file header. Built over one mailbox by MailClient.SmtpMailbox, or by a test over its stand-ins.
type mailSmtpMailbox struct {
	store mailStore
	// the mailbox's deposit, nil where this device may deposit nothing there, which refuses every DSN
	deposit mailSendDepositRepo
	// the recipient a DSN that names no To is filed under: the mailbox's bounce address (MailBounceRecipient)
	dsnRecipient func(ctx context.Context) (string, error)
	settings     *MailOutboxSettings
	clock        Clock
}

// The mailbox over store and deposit, nil settings taking the defaults.
func newMailSmtpMailbox(store mailStore, deposit mailSendDepositRepo, dsnRecipient func(ctx context.Context) (string, error), settings *MailOutboxSettings, clock Clock) *mailSmtpMailbox {
	if settings == nil {
		settings = DefaultMailOutboxSettings()
	}
	return &mailSmtpMailbox{store: store, deposit: deposit, dsnRecipient: dsnRecipient, settings: settings, clock: clockOrReal(clock)}
}

// The binary names under family's 256 shards, each decoded, those of byteCount bytes alone. An absent family or
// shard holds none. Listed at the holder alone (mail_store.go's holder row): o/ and or/ are what a prover host takes an
// entry by, so away from the holder they answer its absence, never the cache's listing.
func (self *mailSmtpMailbox) listSharded(ctx context.Context, family string, byteCount int) ([][]byte, error) {
	keys := [][]byte{}
	err := self.eachSharded(ctx, family, byteCount, func(shard string, shardKeys [][]byte) error {
		keys = append(keys, shardKeys...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// listSharded a shard at a time, shards in their names' order and each shard's names sorted: what a merge with a
// sorted run reads beside it, holding one shard's names at a time (mail_send_result.go's send watch).
func (self *mailSmtpMailbox) eachSharded(ctx context.Context, family string, byteCount int, visit func(shard string, keys [][]byte) error) error {
	holder := mailStoreHolderOf(self.store)
	shards, err := holder.listAtHolder(ctx, family)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	slices.Sort(shards)
	for _, shard := range shards {
		if len(shard) != 2 || strings.Trim(shard, "0123456789abcdef") != "" {
			continue
		}
		names, err := holder.listAtHolder(ctx, family+"/"+shard)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return err
		}
		slices.Sort(names)
		keys := [][]byte{}
		for _, name := range names {
			key, err := evsTokenEncoding.DecodeString(name)
			// a name of another shape, or one filed under another shard, is no entry of this family
			if err != nil || len(key) != byteCount || mailBinaryName(key) != name || MailShard(name) != shard {
				continue
			}
			keys = append(keys, key)
		}
		if err := visit(shard, keys); err != nil {
			return err
		}
	}
	return nil
}

// Replaces path with content, whatever stands there: read its version, write over it, read again when another
// writer moved it in between.
func (self *mailSmtpMailbox) replace(ctx context.Context, path string, content []byte, maxByteCount int) error {
	for attempt := 0; ; attempt += 1 {
		_, version, err := self.store.Read(ctx, path, maxByteCount)
		switch {
		case errors.Is(err, ErrEvsPathAbsent):
			version = 0
		case err != nil:
			// a file past the bound is none this side wrote, and is left as it stands
			return err
		}
		_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: version}})
		if err == nil {
			return nil
		}
		if !mailStoreConflictOn(err, path) || self.settings.WriteRetryCount <= attempt {
			return err
		}
	}
}

// Removes the version accepted by the predicate, checking its replacement again after a conflict. Nil accepts
// any version. An absent file does not count as a removal.
func (self *mailSmtpMailbox) removeIf(ctx context.Context, path string, maxByteCount int, accept func([]byte) (bool, error)) (bool, error) {
	for attempt := 0; ; attempt += 1 {
		content, version, err := self.store.Read(ctx, path, maxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if accept != nil {
			if remove, err := accept(content); err != nil || !remove {
				return false, err
			}
		}
		_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: path, Remove: true, IfVersion: version}})
		if err == nil {
			return true, nil
		}
		if !mailStoreConflictOn(err, path) || self.settings.WriteRetryCount <= attempt {
			return false, err
		}
	}
}

// See SmtpMailbox.
func (self *mailSmtpMailbox) ListOutbox(ctx context.Context) ([][]byte, error) {
	return self.listSharded(ctx, mailOutboxFamily, mailEffectKeyByteCount)
}

// See SmtpMailbox: the entry read into a blob (the file header's o/ row), which the file's Close gives back.
func (self *mailSmtpMailbox) ReadOutbox(ctx context.Context, effectKey []byte) (*SmtpOutboxFile, error) {
	path, err := MailOutboxPath(effectKey)
	if err != nil {
		return nil, ErrSmtpMailboxNotFound
	}
	content, version, err := self.store.ReadBlob(ctx, path, int64(self.settings.OutboxFileMaxByteCount))
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, ErrSmtpMailboxNotFound
	}
	if err != nil {
		return nil, err
	}
	return mailOutboxFileOf(effectKey, content, version, self.settings)
}

// See SmtpMailbox. The entry is removed at the version that stands, which a read into a blob learns and drops, its
// bytes never held (owner decision 815).
func (self *mailSmtpMailbox) RemoveOutbox(ctx context.Context, effectKey []byte) error {
	path, err := MailOutboxPath(effectKey)
	if err != nil {
		return nil
	}
	testHookBarrier("mail.outbox.remove.before", "")
	_, err = self.removeStanding(ctx, path, int64(self.settings.OutboxFileMaxByteCount))
	testHookBarrier("mail.outbox.remove.after", "")
	return err
}

// Removes the version that stands at path, whatever it holds: its version learned through a read into a blob, closed
// unread, checking its replacement's again after a conflict. An absent file does not count as a removal.
func (self *mailSmtpMailbox) removeStanding(ctx context.Context, path string, maxByteCount int64) (bool, error) {
	for attempt := 0; ; attempt += 1 {
		standing, version, err := self.store.ReadBlob(ctx, path, maxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		standing.Close()
		_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: path, Remove: true, IfVersion: version}})
		if err == nil {
			return true, nil
		}
		if !mailStoreConflictOn(err, path) || self.settings.WriteRetryCount <= attempt {
			return false, err
		}
	}
}

// The version of the o/ entry at path that is file: the version this mailbox read file at, else, for a file it did
// not read, the standing entry's where it holds file's Signed and message, by SHA-256 and never two copies in memory;
// 0 where something else stands there or nothing does.
func (self *mailSmtpMailbox) outboxVersionOf(ctx context.Context, path string, file *SmtpOutboxFile) (uint64, error) {
	if file.version != 0 {
		return file.version, nil
	}
	standing, version, err := self.store.ReadBlob(ctx, path, int64(self.settings.OutboxFileMaxByteCount))
	if errors.Is(err, ErrEvsPathAbsent) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	held, err := mailOutboxFileOf(file.EffectKey, standing, version, self.settings)
	if errors.Is(err, ErrMailOutboxFileInvalid) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer held.Close()
	if !bytes.Equal(held.Signed, file.Signed) || file.Message == nil || held.Message.Size() != file.Message.Size() {
		return 0, nil
	}
	heldSum, err := mailSourceSha256(held.Message)
	if err != nil {
		return 0, err
	}
	fileSum, err := mailSourceSha256(file.Message)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(heldSum, fileSum) {
		return 0, nil
	}
	return version, nil
}

// The runner has verified the signature and message in file. Keep an older receipt's outcomes and unknown
// fields when adding that authenticated send ID, in the same conditional write that removes its last source.
func (self *mailSmtpMailbox) removeVerifiedOutbox(ctx context.Context, file *SmtpOutboxFile, sendId Id, domainCount int) (bool, error) {
	path, err := MailOutboxPath(file.EffectKey)
	if err != nil {
		return false, err
	}
	outcomePath, err := MailOutcomePath(file.EffectKey)
	if err != nil {
		return false, err
	}
	// the entry verified is the one removed: the removal is held to the version it was read at, which no other
	// entry's bytes stand at, so nothing of it is read again
	outboxVersion, err := self.outboxVersionOf(ctx, path, file)
	if err != nil || outboxVersion == 0 {
		return false, err
	}
	for attempt := 0; ; attempt += 1 {
		content, version, err := self.store.Read(ctx, outcomePath, self.settings.OutcomeRecordMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		record := &protocol.MailOutcomeRecord{}
		if err := proto.Unmarshal(content, record); err != nil {
			return false, err
		}
		outcomes, err := SmtpMailboxOutcomes(record)
		if err != nil || !smtpOutcomesEnded(outcomes, domainCount) {
			return false, err
		}
		if sendId != (Id{}) && (len(record.SendId) == 0 || bytes.Equal(record.SendId, (Id{}).Bytes())) {
			record.SendId = sendId.Bytes()
			content, err = proto.MarshalOptions{Deterministic: true}.Marshal(record)
			if err != nil {
				return false, err
			}
			if len(content) > self.settings.OutcomeRecordMaxByteCount {
				return false, ErrMailStoreTooLarge
			}
		}
		// Checking both versions also prevents a completed row reopened for another host from losing its entry.
		testHookBarrier("mail.outbox.remove.before", "")
		_, err = self.store.Write(ctx, []*mailStoreWrite{
			{Path: path, Remove: true, IfVersion: outboxVersion},
			{Path: outcomePath, Content: content, IfVersion: version},
		})
		testHookBarrier("mail.outbox.remove.after", "")
		if err == nil {
			return true, nil
		}
		if mailStoreConflictOn(err, path) {
			// A different entry needs its own signature check in the next pass.
			return false, nil
		}
		if !mailStoreConflictOn(err, outcomePath) || self.settings.WriteRetryCount <= attempt {
			return false, err
		}
	}
}

// See SmtpMailbox. The record names its send as the file header's or/ row says: a write that creates it reads the send
// from the o/ entry under effectKey, and a later one keeps what the record standing names.
func (self *mailSmtpMailbox) WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome) error {
	path, err := MailOutcomePath(effectKey)
	if err != nil {
		return err
	}
	outboxPath, err := MailOutboxPath(effectKey)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt += 1 {
		standing, version, err := self.store.Read(ctx, path, self.settings.OutcomeRecordMaxByteCount)
		previous := &protocol.MailOutcomeRecord{}
		switch {
		case errors.Is(err, ErrEvsPathAbsent), err != nil && SmtpMailboxHolderAway(err) && self.outboxOnlyQueued(ctx, effectKey):
			// the file header's holder row: none stands for an entry only this device's queue holds but its own
			version = 0
			if previous.SendId, err = self.outboxSendId(ctx, effectKey); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if proto.Unmarshal(standing, previous) != nil {
				// Preserve the existing recovery behavior for an unreadable older record.
				previous.Reset()
			}
			if mailOutcomeRecordCancelled(previous) {
				// a person took the send back (mail_send_cancel.go): a host that read the entry before starts nothing
				return ErrSmtpMailboxNotTaken
			}
		}
		record, err := SmtpMailboxOutcomeRecord(outcomes, previous)
		if err != nil {
			return err
		}
		content, err := proto.MarshalOptions{Deterministic: true}.Marshal(record)
		if err != nil {
			return err
		}
		if self.settings.OutcomeRecordMaxByteCount < len(content) {
			return ErrMailStoreTooLarge
		}
		// joined to the entry's o/ change while that waits in this device's queue (mail_store.go's join row)
		_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: version, Joins: outboxPath}})
		if err == nil {
			return nil
		}
		if !mailStoreConflictOn(err, path) || self.settings.WriteRetryCount <= attempt {
			return err
		}
	}
}

// The send_id a record created under effectKey names: the send its o/ entry's Message-ID names, nil where no entry of
// the outbox's format stands there or its message names no send of MailOutboxMessageId's form. An error is a read
// that could not answer, which fails the write as any of its reads would.
func (self *mailSmtpMailbox) outboxSendId(ctx context.Context, effectKey []byte) ([]byte, error) {
	file, err := self.ReadOutbox(ctx, effectKey)
	switch {
	case errors.Is(err, ErrSmtpMailboxNotFound), errors.Is(err, ErrMailOutboxFileInvalid), errors.Is(err, ErrMailStoreTooLarge):
		return nil, nil
	case err != nil:
		return nil, err
	}
	defer file.Close()
	sendId, ok := mailOutboxSendIdOfSource(file.Message)
	if !ok {
		return nil, nil
	}
	return sendId.Bytes(), nil
}

// See SmtpMailbox.
func (self *mailSmtpMailbox) ListOutcomes(ctx context.Context) ([][]byte, error) {
	return self.listSharded(ctx, mailOutcomeFamily, mailEffectKeyByteCount)
}

// See SmtpMailbox.
func (self *mailSmtpMailbox) ReadOutcomes(ctx context.Context, effectKey []byte) ([]*SmtpDomainOutcome, error) {
	_, outcomes, err := self.ReadSendOutcomes(ctx, effectKey)
	return outcomes, err
}

// See MailSendOutcomeReader.
func (self *mailSmtpMailbox) ReadSendOutcomes(ctx context.Context, effectKey []byte) (Id, []*SmtpDomainOutcome, error) {
	path, err := MailOutcomePath(effectKey)
	if err != nil {
		return Id{}, nil, ErrSmtpMailboxNotFound
	}
	content, _, err := self.store.Read(ctx, path, self.settings.OutcomeRecordMaxByteCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return Id{}, nil, ErrSmtpMailboxNotFound
	}
	if err != nil {
		if SmtpMailboxHolderAway(err) && self.outboxOnlyQueued(ctx, effectKey) {
			// the file header's holder row: no record but this device's own can stand for an entry only it holds
			return Id{}, nil, ErrSmtpMailboxNotFound
		}
		return Id{}, nil, err
	}
	return mailDecodeSendOutcomes(content)
}

// Whether the o/ entry under effectKey stands only in this device's write queue, which the holder has not had.
func (self *mailSmtpMailbox) outboxOnlyQueued(ctx context.Context, effectKey []byte) bool {
	path, err := MailOutboxPath(effectKey)
	if err != nil {
		return false
	}
	queued, err := mailStoreHolderOf(self.store).queuedPaths(ctx, mailOutboxFamily)
	return err == nil && slices.Contains(queued, path)
}

// See SmtpHolderMailbox and the file header's holder row. On a store no other device holds, the read and the write are
// the store's own, so the hand-off holds there too.
func (self *mailSmtpMailbox) WriteOutcomesAtHolder(ctx context.Context, effectKey []byte, outcomes []*SmtpDomainOutcome, take func(standing []*SmtpDomainOutcome) bool) error {
	path, err := MailOutcomePath(effectKey)
	if err != nil {
		return err
	}
	holder := mailStoreHolderOf(self.store)
	away := func(err error) error {
		if errors.Is(err, ErrMailStoreQueued) || SmtpMailboxHolderAway(err) {
			return fmt.Errorf("%w: %w", ErrSmtpMailboxHolderAway, err)
		}
		return err
	}
	standing, version, err := holder.readAtHolder(ctx, path, self.settings.OutcomeRecordMaxByteCount)
	previous := &protocol.MailOutcomeRecord{}
	var standingOutcomes []*SmtpDomainOutcome
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		version = 0
		if previous.SendId, err = self.outboxSendId(ctx, effectKey); err != nil {
			return away(err)
		}
	case err != nil:
		return away(err)
	default:
		if proto.Unmarshal(standing, previous) != nil {
			// an unreadable record is replaced, as WriteOutcomes replaces one
			previous.Reset()
		} else if standingOutcomes, err = SmtpMailboxOutcomes(previous); err != nil {
			standingOutcomes = nil
		}
	}
	if mailOutcomeRecordCancelled(previous) || take != nil && !take(standingOutcomes) {
		return ErrSmtpMailboxNotTaken
	}
	record, err := SmtpMailboxOutcomeRecord(outcomes, previous)
	if err != nil {
		return err
	}
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(record)
	if err != nil {
		return err
	}
	if self.settings.OutcomeRecordMaxByteCount < len(content) {
		return ErrMailStoreTooLarge
	}
	testHookBarrier("mail.outbox.claim.before", "")
	_, err = holder.writeAtHolder(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: version}})
	testHookBarrier("mail.outbox.claim.after", "")
	if mailStoreConflictOn(err, path) {
		return fmt.Errorf("%w: %w", ErrSmtpMailboxNotTaken, err)
	}
	return away(err)
}

// See SmtpHolderMailbox: the effect keys of the o/ paths a waiting change of this device's queue writes.
func (self *mailSmtpMailbox) ListQueuedOutbox(ctx context.Context) ([][]byte, error) {
	paths, err := mailStoreHolderOf(self.store).queuedPaths(ctx, mailOutboxFamily)
	if err != nil {
		return nil, err
	}
	effectKeys := [][]byte{}
	for _, path := range paths {
		shard, name, ok := strings.Cut(strings.TrimPrefix(path, mailOutboxFamily+"/"), "/")
		if !ok {
			continue
		}
		key, err := evsTokenEncoding.DecodeString(name)
		// a name of another shape, or one filed under another shard, is no entry of this family
		if err != nil || len(key) != mailEffectKeyByteCount || mailBinaryName(key) != name || MailShard(name) != shard {
			continue
		}
		if !slices.ContainsFunc(effectKeys, func(listed []byte) bool { return bytes.Equal(listed, key) }) {
			effectKeys = append(effectKeys, key)
		}
	}
	return effectKeys, nil
}

// The send identity and per-domain results from the encrypted mailbox record.
func mailDecodeSendOutcomes(content []byte) (Id, []*SmtpDomainOutcome, error) {
	record := &protocol.MailOutcomeRecord{}
	if err := proto.Unmarshal(content, record); err != nil {
		return Id{}, nil, err
	}
	outcomes, err := SmtpMailboxOutcomes(record)
	if err != nil {
		return Id{}, nil, err
	}
	// a send_id of another length names no send
	sendId, err := IdFromBytes(record.GetSendId())
	if err != nil {
		sendId = Id{}
	}
	return sendId, outcomes, nil
}

// Removes each or/ record whose outcomes all have known update times before the retention cutoff (§15.7's 30 days).
// An unreadable record is kept. Other records can still expire during the same sweep.
func (self *mailSmtpMailbox) RemoveExpiredOutcomes(ctx context.Context) (int, error) {
	effectKeys, err := self.ListOutcomes(ctx)
	if err != nil {
		return 0, err
	}
	cutoff := self.clock.Now().Add(-self.settings.OutcomeKeepDuration)
	expired := func(content []byte) (bool, error) {
		_, outcomes, err := mailDecodeSendOutcomes(content)
		if err != nil || len(outcomes) == 0 {
			return false, err
		}
		for _, outcome := range outcomes {
			if outcome.UpdateTime.IsZero() || !outcome.UpdateTime.Before(cutoff) {
				return false, nil
			}
		}
		return true, nil
	}
	removed := 0
	var firstErr error
	for _, effectKey := range effectKeys {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		path, err := MailOutcomePath(effectKey)
		if err != nil {
			return removed, err
		}
		didRemove, err := self.removeIf(ctx, path, self.settings.OutcomeRecordMaxByteCount, expired)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if didRemove {
			removed += 1
		}
	}
	return removed, firstErr
}

// See SmtpMailbox.
func (self *mailSmtpMailbox) WriteProverRecord(ctx context.Context, sidecarId Id, record *SmtpProverRecord) error {
	if record == nil {
		return fmt.Errorf("%w: no prover record", ErrMailOutboxFileInvalid)
	}
	mailRecord, err := record.MailProverRecord()
	if err != nil {
		return err
	}
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(mailRecord)
	if err != nil {
		return err
	}
	if self.settings.ProverRecordMaxByteCount < len(content) {
		return ErrMailStoreTooLarge
	}
	return self.replace(ctx, MailProverPath(sidecarId), content, self.settings.ProverRecordMaxByteCount)
}

// See SmtpMailbox. A record that does not decode is passed over, so one bad file hides no other host.
func (self *mailSmtpMailbox) ListProverRecords(ctx context.Context) (map[Id]*SmtpProverRecord, error) {
	names, err := self.store.List(ctx, mailProverFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return map[Id]*SmtpProverRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	sidecarIdRecords := map[Id]*SmtpProverRecord{}
	for _, name := range names {
		idBytes, err := evsTokenEncoding.DecodeString(name)
		if err != nil || mailBinaryName(idBytes) != name {
			continue
		}
		sidecarId, err := IdFromBytes(idBytes)
		if err != nil {
			continue
		}
		content, _, err := self.store.Read(ctx, MailProverPath(sidecarId), self.settings.ProverRecordMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrMailStoreTooLarge) {
			continue
		}
		if err != nil {
			return nil, err
		}
		mailRecord := &protocol.MailProverRecord{}
		if err := proto.Unmarshal(content, mailRecord); err != nil {
			continue
		}
		record, err := SmtpProverRecordFromMail(mailRecord)
		if err != nil {
			continue
		}
		sidecarIdRecords[sidecarId] = record
	}
	return sidecarIdRecords, nil
}

// The address a DSN is filed under: its To, where that is one address, else the mailbox's bounce address.
func (self *mailSmtpMailbox) dsnRecipientOf(ctx context.Context, dsn []byte) (string, error) {
	if message, err := mail.ReadMessage(bytes.NewReader(dsn)); err == nil {
		if addresses, err := message.Header.AddressList("To"); err == nil && len(addresses) == 1 {
			if address := dnsAsciiLower(addresses[0].Address); address != "" {
				return address, nil
			}
		}
	} else {
		return "", ErrMailOutboxDsnInvalid
	}
	if self.dsnRecipient == nil {
		return "", ErrMailOutboxDsnInvalid
	}
	return self.dsnRecipient(ctx)
}

// See SmtpMailbox and the file header's dsn row.
func (self *mailSmtpMailbox) DepositDsn(ctx context.Context, effectKey []byte, dsn []byte) error {
	if len(dsn) == 0 {
		return ErrMailOutboxDsnInvalid
	}
	if self.deposit == nil {
		return fmt.Errorf("%w: no deposit into this mailbox", ErrMailSendUnavailable)
	}
	recipient, err := self.dsnRecipientOf(ctx, dsn)
	if err != nil {
		return err
	}
	plaintext, err := MailSameNetworkDeposit(dsn, "", []string{recipient})
	if err != nil {
		return err
	}
	testHookBarrier("mail.outbox.dsn.before", "")
	_, err = self.deposit.Deposit(ctx, &EvsDepositArgs{Body: bytes.NewReader(plaintext), Size: int64(len(plaintext))})
	testHookBarrier("mail.outbox.dsn.after", "")
	return err
}
