//go:build !sidecar_http

// T2's sidecar.SmtpMailbox: a member's o/, or/ and p/ in memory, until MAIL-M9-02's mailSmtpMailbox.
// or/ and p/ are held in their wire forms, MailOutcomeRecord and MailProverRecord (§15.7,
// plan-MAIL-format-bytes#5), so what a sender writes is refused or read back exactly as a mailbox on
// those formats would. An or/ record names its send as MAIL's does (QD-1122): the write that creates
// it takes the send its o/ entry's Message-ID names (sidecar.MailOutboxSendIdOf), and a later write
// keeps what the record holds, which ReadSendOutcomes reads back. PutOutbox stands in for MAIL's write
// of o/, which the seam has no method for. Calls go through hostCall, so a plan under FaultOpHost with
// the key "smtpmailbox.<Method>" reaches them, and each is counted. RunSmtpMailboxSuite holds this fake
// and the real mailbox to the same promises. Safe for concurrent use.
//
// It is also a sidecar.SmtpHolderMailbox (D-SMTP-24), a store another device holds, which SetHolderAway sends away
// and brings back. While the holder is away a write at the holder, a listing of o/ and a read of p/ answer its
// absence (EVS_HOLDER_OFFLINE), and every other write is kept as a device's write queue keeps it: the fake has one
// view, so the write is applied at once, as the writing device's own reads show it, and counted (QueuedWriteCount),
// and an o/ entry PutOutbox writes then is what ListQueuedOutbox names until the holder is back. Cache gives a view
// whose or/ reads stand still until it refreshes, a device's cache that has not read again.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	_ sidecar.SmtpMailbox           = (*FakeSmtpMailbox)(nil)
	_ sidecar.SmtpHolderMailbox     = (*FakeSmtpMailbox)(nil)
	_ sidecar.MailSendOutcomeReader = (*FakeSmtpMailbox)(nil)
	_ sidecar.SmtpHolderMailbox     = (*FakeSmtpMailboxCache)(nil)
)

var (
	errFakeSmtpMailboxEmptyDsn  = errors.New("a dsn with no bytes")
	errFakeSmtpMailboxNoMeasure = errors.New("a prover measure needs a time after the epoch")
	// the dial's own error in the holder's absence (SetHolderAway)
	errFakeSmtpMailboxHolderAway = errors.New("the mailbox's holder is away")
)

// One DepositDsn, as the fake kept it.
type FakeSmtpDsn struct {
	EffectKey []byte
	Dsn       []byte
}

// A member's mailbox, in memory.
type FakeSmtpMailbox struct {
	faults *FaultQueue

	stateLock sync.Mutex
	// by string(effect key)
	outbox map[string]*sidecar.SmtpOutboxFile
	// by string(effect key): MailOutcomeRecord's bytes
	outcomes map[string][]byte
	// MailProverRecord's bytes
	proverRecords map[sidecar.Id][]byte
	dsns          []*FakeSmtpDsn
	opCounts      map[string]int
	// the holder of the store away (the file's comment), and since when
	holderAway  bool
	holderSince time.Time
	// the o/ entries PutOutbox wrote while the holder was away, in order
	queuedOutbox [][]byte
	// writes kept as the write queue keeps them while the holder was away
	queuedWriteCount int
}

// A nil faults takes a fresh queue.
func NewFakeSmtpMailbox(faults *FaultQueue) *FakeSmtpMailbox {
	if faults == nil {
		faults = NewFaultQueue()
	}
	return &FakeSmtpMailbox{
		faults:        faults,
		outbox:        map[string]*sidecar.SmtpOutboxFile{},
		outcomes:      map[string][]byte{},
		proverRecords: map[sidecar.Id][]byte{},
		opCounts:      map[string]int{},
	}
}

// One call through the fault queue and the count, serve running under the lock.
func (self *FakeSmtpMailbox) call(ctx context.Context, method string, serve func() error) error {
	return hostCall(ctx, self.faults, "smtpmailbox."+method, func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.opCounts["smtpmailbox."+method] += 1
		return serve()
	})
}

// How many times method ran, by its seam name, such as "WriteOutcomes".
func (self *FakeSmtpMailbox) OpCount(method string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.opCounts["smtpmailbox."+method]
}

// A copy of file, its message a reader of its own over bytes of its own.
func copySmtpOutboxFile(file *sidecar.SmtpOutboxFile) *sidecar.SmtpOutboxFile {
	message, _ := file.MessageBytes()
	return &sidecar.SmtpOutboxFile{
		EffectKey: bytes.Clone(file.EffectKey),
		Signed:    bytes.Clone(file.Signed),
		Message:   bytes.NewReader(bytes.Clone(message)),
	}
}

// MAIL's write of o/<h>/<effect_key> (§15.10's step 4), created only if absent: false when an entry
// already holds the key, which keeps its first bytes. While the holder is away the entry is queued (the file's
// comment).
func (self *FakeSmtpMailbox) PutOutbox(effectKey []byte, signed []byte, message []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.outbox[string(effectKey)]; ok {
		return false
	}
	self.outbox[string(effectKey)] = copySmtpOutboxFile(&sidecar.SmtpOutboxFile{EffectKey: effectKey, Signed: signed, Message: bytes.NewReader(message)})
	self.noteQueuedWithLock()
	if self.holderAway {
		self.queuedOutbox = append(self.queuedOutbox, bytes.Clone(effectKey))
	}
	return true
}

// Sends the holder of the store away, as of since, or brings it back, which delivers what was queued meanwhile: the
// fake's one view holds it already, so ListQueuedOutbox names nothing more.
func (self *FakeSmtpMailbox) SetHolderAway(away bool, since time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.holderAway, self.holderSince = away, since
	if !away {
		self.queuedOutbox = nil
	}
}

// How many writes were kept as the write queue keeps them while the holder was away.
func (self *FakeSmtpMailbox) QueuedWriteCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.queuedWriteCount
}

// Counts a write the write queue keeps, where the holder is away; the caller holds the lock.
func (self *FakeSmtpMailbox) noteQueuedWithLock() {
	if self.holderAway {
		self.queuedWriteCount += 1
	}
}

// The holder's absence as evs answers it, nil while it is reachable; the caller holds the lock.
func (self *FakeSmtpMailbox) awayWithLock() error {
	if !self.holderAway {
		return nil
	}
	return &sidecar.EvsHolderOfflineError{HolderId: fakeSmtpMailboxHolderId, Holder: "holder", Since: self.holderSince, Err: errFakeSmtpMailboxHolderAway}
}

// The sidecar the fake's holder is, which its absence names.
var fakeSmtpMailboxHolderId = sidecar.Id{0x68, 0x6f, 0x6c, 0x64}

// Every DSN deposited, in order.
func (self *FakeSmtpMailbox) Dsns() []*FakeSmtpDsn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	dsns := make([]*FakeSmtpDsn, 0, len(self.dsns))
	for _, dsn := range self.dsns {
		dsns = append(dsns, &FakeSmtpDsn{EffectKey: bytes.Clone(dsn.EffectKey), Dsn: bytes.Clone(dsn.Dsn)})
	}
	return dsns
}

// See sidecar.SmtpMailbox. Keys come back sorted, which the seam does not promise.
func (self *FakeSmtpMailbox) ListOutbox(ctx context.Context) ([][]byte, error) {
	var effectKeys [][]byte
	err := self.call(ctx, "ListOutbox", func() error {
		if err := self.awayWithLock(); err != nil {
			return err
		}
		for _, key := range slices.Sorted(maps.Keys(self.outbox)) {
			effectKeys = append(effectKeys, []byte(key))
		}
		return nil
	})
	return effectKeys, err
}

func (self *FakeSmtpMailbox) ReadOutbox(ctx context.Context, effectKey []byte) (*sidecar.SmtpOutboxFile, error) {
	var file *sidecar.SmtpOutboxFile
	err := self.call(ctx, "ReadOutbox", func() error {
		kept, ok := self.outbox[string(effectKey)]
		if !ok {
			return sidecar.ErrSmtpMailboxNotFound
		}
		file = copySmtpOutboxFile(kept)
		return nil
	})
	return file, err
}

func (self *FakeSmtpMailbox) RemoveOutbox(ctx context.Context, effectKey []byte) error {
	return self.call(ctx, "RemoveOutbox", func() error {
		delete(self.outbox, string(effectKey))
		self.noteQueuedWithLock()
		return nil
	})
}

// Encodes as or/ holds them, refusing what the wire form refuses, the record naming its send as the file's comment
// says.
func (self *FakeSmtpMailbox) WriteOutcomes(ctx context.Context, effectKey []byte, outcomes []*sidecar.SmtpDomainOutcome) error {
	return self.call(ctx, "WriteOutcomes", func() error {
		if err := self.writeOutcomesWithLock(effectKey, outcomes, nil); err != nil {
			return err
		}
		self.noteQueuedWithLock()
		return nil
	})
}

// Replaces or/ as WriteOutcomes does, over a record take accepts where take is not nil (ErrSmtpMailboxNotTaken
// otherwise, nothing written); the caller holds the lock.
func (self *FakeSmtpMailbox) writeOutcomesWithLock(effectKey []byte, outcomes []*sidecar.SmtpDomainOutcome, take func(standing []*sidecar.SmtpDomainOutcome) bool) error {
	previous := &protocol.MailOutcomeRecord{}
	var standingOutcomes []*sidecar.SmtpDomainOutcome
	if standing, ok := self.outcomes[string(effectKey)]; ok {
		if proto.Unmarshal(standing, previous) != nil {
			previous.Reset()
		} else if decoded, err := sidecar.SmtpMailboxOutcomes(previous); err == nil {
			standingOutcomes = decoded
		}
	} else if file, ok := self.outbox[string(effectKey)]; ok {
		message, _ := file.MessageBytes()
		if sendId, ok := sidecar.MailOutboxSendIdOf(message); ok {
			previous.SendId = sendId.Bytes()
		}
	}
	if take != nil && !take(standingOutcomes) {
		return sidecar.ErrSmtpMailboxNotTaken
	}
	record, err := sidecar.SmtpMailboxOutcomeRecord(outcomes, previous)
	if err != nil {
		return err
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(record)
	if err != nil {
		return err
	}
	self.outcomes[string(effectKey)] = encoded
	return nil
}

// See sidecar.SmtpHolderMailbox: refused with the holder's absence while it is away, else WriteOutcomes over a record
// take accepts.
func (self *FakeSmtpMailbox) WriteOutcomesAtHolder(ctx context.Context, effectKey []byte, outcomes []*sidecar.SmtpDomainOutcome, take func(standing []*sidecar.SmtpDomainOutcome) bool) error {
	return self.call(ctx, "WriteOutcomesAtHolder", func() error {
		if err := self.awayWithLock(); err != nil {
			return fmt.Errorf("%w: %w", sidecar.ErrSmtpMailboxHolderAway, err)
		}
		if take == nil {
			take = func([]*sidecar.SmtpDomainOutcome) bool { return true }
		}
		return self.writeOutcomesWithLock(effectKey, outcomes, take)
	})
}

// See sidecar.SmtpHolderMailbox: the entries PutOutbox wrote while the holder was away, in order.
func (self *FakeSmtpMailbox) ListQueuedOutbox(ctx context.Context) ([][]byte, error) {
	var effectKeys [][]byte
	err := self.call(ctx, "ListQueuedOutbox", func() error {
		for _, key := range self.queuedOutbox {
			effectKeys = append(effectKeys, bytes.Clone(key))
		}
		return nil
	})
	return effectKeys, err
}

func (self *FakeSmtpMailbox) ListOutcomes(ctx context.Context) ([][]byte, error) {
	var effectKeys [][]byte
	err := self.call(ctx, "ListOutcomes", func() error {
		for _, key := range slices.Sorted(maps.Keys(self.outcomes)) {
			effectKeys = append(effectKeys, []byte(key))
		}
		return nil
	})
	return effectKeys, err
}

func (self *FakeSmtpMailbox) ReadOutcomes(ctx context.Context, effectKey []byte) ([]*sidecar.SmtpDomainOutcome, error) {
	_, outcomes, err := self.readOutcomes(ctx, "ReadOutcomes", effectKey)
	return outcomes, err
}

// See sidecar.MailSendOutcomeReader.
func (self *FakeSmtpMailbox) ReadSendOutcomes(ctx context.Context, effectKey []byte) (sidecar.Id, []*sidecar.SmtpDomainOutcome, error) {
	return self.readOutcomes(ctx, "ReadSendOutcomes", effectKey)
}

// One record read back through method's seam: its send, the zero Id for none, and its outcomes.
func (self *FakeSmtpMailbox) readOutcomes(ctx context.Context, method string, effectKey []byte) (sidecar.Id, []*sidecar.SmtpDomainOutcome, error) {
	var encoded []byte
	err := self.call(ctx, method, func() error {
		kept, ok := self.outcomes[string(effectKey)]
		if !ok {
			return sidecar.ErrSmtpMailboxNotFound
		}
		encoded = kept
		return nil
	})
	if err != nil {
		return sidecar.Id{}, nil, err
	}
	record := &protocol.MailOutcomeRecord{}
	if err := proto.Unmarshal(encoded, record); err != nil {
		return sidecar.Id{}, nil, err
	}
	outcomes, err := sidecar.SmtpMailboxOutcomes(record)
	if err != nil {
		return sidecar.Id{}, nil, err
	}
	// a send_id of another length names no send
	sendId, err := sidecar.IdFromBytes(record.GetSendId())
	if err != nil {
		sendId = sidecar.Id{}
	}
	return sendId, outcomes, nil
}

// Encodes as p/ holds it.
func (self *FakeSmtpMailbox) WriteProverRecord(ctx context.Context, sidecarId sidecar.Id, record *sidecar.SmtpProverRecord) error {
	if record == nil {
		return errFakeSmtpMailboxNoMeasure
	}
	mailRecord, err := record.MailProverRecord()
	if err != nil {
		return errors.Join(errFakeSmtpMailboxNoMeasure, err)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(mailRecord)
	if err != nil {
		return err
	}
	return self.call(ctx, "WriteProverRecord", func() error {
		self.proverRecords[sidecarId] = encoded
		self.noteQueuedWithLock()
		return nil
	})
}

func (self *FakeSmtpMailbox) ListProverRecords(ctx context.Context) (map[sidecar.Id]*sidecar.SmtpProverRecord, error) {
	encodedRecords := map[sidecar.Id][]byte{}
	err := self.call(ctx, "ListProverRecords", func() error {
		if err := self.awayWithLock(); err != nil {
			return err
		}
		maps.Copy(encodedRecords, self.proverRecords)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sidecarIdRecords := map[sidecar.Id]*sidecar.SmtpProverRecord{}
	for sidecarId, encoded := range encodedRecords {
		mailRecord := &protocol.MailProverRecord{}
		if err := proto.Unmarshal(encoded, mailRecord); err != nil {
			return nil, err
		}
		record, err := sidecar.SmtpProverRecordFromMail(mailRecord)
		if err != nil {
			return nil, err
		}
		sidecarIdRecords[sidecarId] = record
	}
	return sidecarIdRecords, nil
}

func (self *FakeSmtpMailbox) DepositDsn(ctx context.Context, effectKey []byte, dsn []byte) error {
	if len(dsn) == 0 {
		return errFakeSmtpMailboxEmptyDsn
	}
	return self.call(ctx, "DepositDsn", func() error {
		self.dsns = append(self.dsns, &FakeSmtpDsn{EffectKey: bytes.Clone(effectKey), Dsn: bytes.Clone(dsn)})
		return nil
	})
}

// A device's cache over a FakeSmtpMailbox (the file's comment): or/ reads answer the records as they stood at its last
// Refresh, as a cache that has not read again shows them, and every other call, writes and the hand-off at the holder
// among them, reaches the mailbox.
type FakeSmtpMailboxCache struct {
	*FakeSmtpMailbox

	cacheLock sync.Mutex
	// by string(effect key): MailOutcomeRecord's bytes as they stood
	outcomes map[string][]byte
}

// A cache over the mailbox as it stands now.
func (self *FakeSmtpMailbox) Cache() *FakeSmtpMailboxCache {
	cache := &FakeSmtpMailboxCache{FakeSmtpMailbox: self}
	cache.Refresh()
	return cache
}

// Reads the mailbox's or/ again.
func (self *FakeSmtpMailboxCache) Refresh() {
	outcomes := func() map[string][]byte {
		self.FakeSmtpMailbox.stateLock.Lock()
		defer self.FakeSmtpMailbox.stateLock.Unlock()
		return maps.Clone(self.FakeSmtpMailbox.outcomes)
	}()
	self.cacheLock.Lock()
	defer self.cacheLock.Unlock()
	self.outcomes = outcomes
}

// See sidecar.SmtpMailbox: the record as the cache last read it.
func (self *FakeSmtpMailboxCache) ReadOutcomes(ctx context.Context, effectKey []byte) ([]*sidecar.SmtpDomainOutcome, error) {
	_, outcomes, err := self.ReadSendOutcomes(ctx, effectKey)
	return outcomes, err
}

// See sidecar.MailSendOutcomeReader: the record as the cache last read it.
func (self *FakeSmtpMailboxCache) ReadSendOutcomes(ctx context.Context, effectKey []byte) (sidecar.Id, []*sidecar.SmtpDomainOutcome, error) {
	encoded, ok := func() ([]byte, bool) {
		self.cacheLock.Lock()
		defer self.cacheLock.Unlock()
		encoded, ok := self.outcomes[string(effectKey)]
		return encoded, ok
	}()
	if !ok {
		return sidecar.Id{}, nil, sidecar.ErrSmtpMailboxNotFound
	}
	record := &protocol.MailOutcomeRecord{}
	if err := proto.Unmarshal(encoded, record); err != nil {
		return sidecar.Id{}, nil, err
	}
	outcomes, err := sidecar.SmtpMailboxOutcomes(record)
	if err != nil {
		return sidecar.Id{}, nil, err
	}
	sendId, err := sidecar.IdFromBytes(record.GetSendId())
	if err != nil {
		sendId = sidecar.Id{}
	}
	return sendId, outcomes, nil
}
