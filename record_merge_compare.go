//go:build !ios_extension && !sidecar_http

// What a vault's merge can't carry, and the pass that compares two vaults without writing (record_merge.go's behind and
// compare rows; STORE-MOVE.md's second device's storage).
//
//	behind   judged for each entry of the source from what its reader verified. A writer is judged once, since all its
//	         entries hold to one key and to the destination's state now, so it goes whole or not at all
//	compare  what the destination's own reader of this device finds, by leaf. The source's body counts as there while the
//	         destination opens it, keeps it in a body file of its own, or lost its key to an ERASE there. A header with
//	         no key that a merge filed counts for a source entry whose body was dropped for good, and for no other: one
//	         that is held back, or that this device can't read, is still somewhere
//	writers  RecordVaultMergeWriters: before the merge entry stands, whom it has to name. RecordMergeEntryWriters
//	         makes the entry's list of it

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A writer of a source vault that the destination's log doesn't admit, or whose entries stay behind.
type RecordMergeWriter struct {
	SidecarId Id
	// The hash of the identity key the source's log holds for it (ConfigHostedMergeWriter).
	IdentityKeySha256 [bridge.SigningKeyHashSize]byte
	// Its entries that the merge carries once this device's merge entry names it: 0 for a writer the destination's log
	// has a row for, which no entry may name.
	EntryCount int
	// Its entries that stay behind whatever the entry names.
	BehindCount int
}

// The source vault's writers that args' merge entry has to name, those of the most entries first, and then those whose
// entries stay behind in any case. An entry names ConfigHostedMergeWriterMaxCount at most: the entries of a writer past
// that stay behind too. Writes nothing outside args' scratch, and signs nothing.
func RecordVaultMergeWriters(ctx context.Context, args *RecordVaultMergeArgs) ([]*RecordMergeWriter, error) {
	if args == nil || args.Store == nil || args.Source == nil {
		return nil, recordMergeRefused("no store or source")
	}
	listing := *args
	// a deposit this device can't judge is counted, not refused
	listing.LeaveBehind = true
	run := newRecordVaultMerge(&listing)
	if err := run.checkVaults(); err != nil {
		return nil, err
	}
	if err := run.openScratch(); err != nil {
		return nil, err
	}
	source, firstCopy, err := run.readSource(ctx)
	if err != nil {
		return nil, err
	}
	writerIdWriters := map[Id]*RecordMergeWriter{}
	count := func(writerId Id, entryCount int, behindCount int) {
		writer := writerIdWriters[writerId]
		if writer == nil {
			writer = &RecordMergeWriter{SidecarId: writerId, IdentityKeySha256: bridge.SigningKeyHash(run.sourceAuth.IdentityKey(writerId))}
			writerIdWriters[writerId] = writer
		}
		writer.EntryCount += entryCount
		writer.BehindCount += behindCount
	}
	// a writer without a row is what the entry is for; one with a row is judged as the merge judges it
	take := func(writerId Id, signed []byte) {
		if len(run.destinationAuth.IdentityKey(writerId)) == 0 {
			count(writerId, 1, 0)
		} else if run.writerUnmerged(writerId, signed) != nil {
			count(writerId, 0, 1)
		}
	}
	for _, entry := range source.ordered {
		if entry.Header == nil || entry.State == RecordEntryLost {
			continue
		}
		writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
		if run.entryUnmerged(entry, firstCopy) != nil {
			count(writerId, 0, 1)
			continue
		}
		take(writerId, run.writerSigned[writerId])
	}
	membership, err := run.membership(ctx, source)
	if err != nil {
		return nil, err
	}
	err = run.carryDeposits(ctx, membership, func(header *StoredRecordHeader, entry *RecordDepositedEntry) error {
		take(recordIdOf(header.Header.GetWriterSidecarId()), entry.Signed)
		return nil
	})
	if err := recordMergeCloseError(err, membership.close()); err != nil {
		return nil, err
	}
	for _, behind := range run.result.Behind {
		count(behind.WriterSidecarId, 0, behind.EntryCount)
	}
	writers := []*RecordMergeWriter{}
	for _, writer := range writerIdWriters {
		writers = append(writers, writer)
	}
	slices.SortFunc(writers, func(a *RecordMergeWriter, b *RecordMergeWriter) int {
		return cmp.Or(cmp.Compare(b.EntryCount, a.EntryCount), a.SidecarId.Cmp(b.SidecarId))
	})
	return writers, nil
}

// What a merge entry names of RecordVaultMergeWriters' writers, in the entry's order, and those of whom entries stay
// behind under it, each with their number.
func RecordMergeEntryWriters(writers []*RecordMergeWriter) ([]ConfigHostedMergeWriter, []*RecordMergeBehind) {
	named := []ConfigHostedMergeWriter{}
	behind := &RecordVaultMergeResult{}
	for _, writer := range writers {
		behindCount := writer.BehindCount
		if 0 < writer.EntryCount && len(named) < ConfigHostedMergeWriterMaxCount {
			named = append(named, ConfigHostedMergeWriter{SidecarId: writer.SidecarId, IdentityKeySha256: writer.IdentityKeySha256})
		} else {
			behindCount += writer.EntryCount
		}
		if 0 < behindCount {
			behind.leaveBehind(writer.SidecarId, behindCount)
		}
	}
	slices.SortFunc(named, func(a ConfigHostedMergeWriter, b ConfigHostedMergeWriter) int { return a.SidecarId.Cmp(b.SidecarId) })
	return named, behind.Behind
}

// Whether the source's reader opens the entry with its body, so that the merge carries it keyed. The rest is erased,
// expired, withheld or dropped, or has a body that read invalid.
func recordMergeKeyed(entry *RecordReadEntry) bool {
	if entry.BodyInvalid {
		return false
	}
	switch entry.State {
	case RecordEntryLive, RecordEntryArchived, RecordEntryForked, RecordEntryDeferred:
		return true
	}
	return false
}

// Whether the entry's body never came to the source and its writer may still hold it: not one dropped for good, nor one
// whose key is gone.
func recordMergeWithheld(entry *RecordReadEntry, entryCopy *RecordEntryCopy) bool {
	return entry.BodyApart && entryCopy.BodyPath == "" && !entry.State.KeyGone() && entry.State != RecordEntryDropped
}

// Lists what this device holds back of its own in the source vault (record_merge.go's held row).
func (self *recordVaultMerge) listHeldBodies() error {
	self.heldCounters = map[uint64]bool{}
	if self.args.SourceRecord == nil {
		return nil
	}
	files, err := self.args.SourceRecord.List(recordHeldBodyDirectory + "/" + recordChainIdText(self.args.SourceLogId) + "/")
	if err != nil {
		return err
	}
	for _, file := range files {
		counter, err := strconv.ParseUint(file.Name[strings.LastIndexByte(file.Name, '/')+1:], 10, 64)
		if err == nil && recordHeldBodyName(self.args.SourceLogId, counter) == file.Name {
			self.heldCounters[counter] = true
		}
	}
	return nil
}

// Whether this device holds back the body of the entry at a copy.
func (self *recordVaultMerge) holdsBody(entryCopy *RecordEntryCopy) bool {
	counter, ok := RecordStreamPathCounter(entryCopy.Path)
	return ok && entryCopy.StreamSidecarId == self.args.SidecarId && self.heldCounters[counter]
}

// The sealed body of an entry that has it apart, opened against its header, which the caller closes: from the source's
// file, or where it is withheld from what this device holds back. Or why it is of no use: gone meanwhile, damaged, or
// another entry's.
func (self *recordVaultMerge) readBodyApart(ctx context.Context, entryCopy *RecordEntryCopy, withheld bool, header *StoredRecordHeader, key []byte, salt []byte) (body *Blob, unusable error, err error) {
	if withheld {
		body, err = self.readHeldBody(entryCopy, header.Header.GetSeq())
		if errors.Is(err, ErrRecordChainCorrupt) || errors.Is(err, ErrSidecarStoreAbsent) {
			return nil, err, nil
		}
	} else {
		body, err = self.args.Source.ReadBody(ctx, self.args.SourceLogId, entryCopy.StreamSidecarId, entryCopy.BodyVersion, entryCopy.BodyPath)
	}
	if err != nil {
		return nil, nil, err
	}
	// the merge's own ingest would refuse it at every run
	err = recordOpenCheck(header, body, key, salt)
	if err == nil {
		return body, nil, nil
	}
	err = recordMergeCloseError(err, body.Close())
	if errors.Is(err, ErrRecordBodyInvalid) {
		return nil, err, nil
	}
	return nil, nil, err
}

// The sealed body this device holds back of its entry seq at a copy, ErrRecordChainCorrupt for one gone or damaged.
func (self *recordVaultMerge) readHeldBody(entryCopy *RecordEntryCopy, seq uint64) (*Blob, error) {
	counter, _ := RecordStreamPathCounter(entryCopy.Path)
	store := self.args.SourceRecord
	held, err := NewRecordChainStore(store, self.args.SidecarId).readHeldBody(self.args.SourceLogId, counter)
	if err != nil {
		return nil, err
	}
	if held.Seq != seq {
		return nil, fmt.Errorf("%w: a held body of another entry", ErrRecordChainCorrupt)
	}
	if file := held.file(); file != nil {
		return recordReadFileBlobFrom(store, self.scratch, self.budget, file)
	}
	return CopyToBlob(self.scratch, self.budget, bytes.NewReader(held.SealedBody), held.byteCount())
}

// Reads the source whole, and what gives each entry's first copy in a writer's own stream, nil for an entry in none.
func (self *recordVaultMerge) readSource(ctx context.Context) (*recordMergeSnapshot, func(entry *RecordReadEntry) *RecordEntryCopy, error) {
	source, err := self.readLog(ctx, "source", self.args.Source, self.args.SourceAuth, self.args.SourceLogId)
	if err != nil {
		return nil, nil, err
	}
	if !source.complete {
		return nil, nil, fmt.Errorf("record: a vault's merge: the source vault did not read whole")
	}
	self.writerSigned, self.sourceHidden = source.writerSigned, source.hidden
	firstCopy, err := self.firstCopies(ctx)
	if err != nil {
		return nil, nil, err
	}
	return source, firstCopy, nil
}

// See readSource.
func (self *recordVaultMerge) firstCopies(ctx context.Context) (func(entry *RecordReadEntry) *RecordEntryCopy, error) {
	heads, err := self.args.Source.Streams(ctx, self.args.SourceLogId)
	if err != nil {
		return nil, err
	}
	writerStreams := map[Id]bool{}
	for _, head := range heads {
		writerStreams[head.SidecarId] = true
	}
	return func(entry *RecordReadEntry) *RecordEntryCopy {
		for _, entryCopy := range entry.Copies {
			if writerStreams[entryCopy.StreamSidecarId] {
				return entryCopy
			}
		}
		return nil
	}, nil
}

// Why the merge can't carry an entry of the source, nil for one it carries.
func (self *recordVaultMerge) unmerged(entry *RecordReadEntry, firstCopy func(entry *RecordReadEntry) *RecordEntryCopy) error {
	if err := self.entryUnmerged(entry, firstCopy); err != nil {
		return err
	}
	writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
	return self.writerUnmerged(writerId, self.writerSigned[writerId])
}

// unmerged's reasons that lie in the entry itself, whoever its writer is.
func (self *recordVaultMerge) entryUnmerged(entry *RecordReadEntry, firstCopy func(entry *RecordReadEntry) *RecordEntryCopy) error {
	if entry.Right != RecordEntryRightJudged {
		// merged, it could read as judged in its source's log
		return fmt.Errorf("an entry whose right is %s", entry.Right)
	}
	if entry.State == RecordEntryHidden {
		// merged, it would be shown again, or without its text be erased for good
		return errors.New("an entry an erasure hides that nobody can vouch for")
	}
	if logId, other := entry.SourceLogId(); other {
		return fmt.Errorf("an entry of another log, %s", logId)
	}
	entryCopy := firstCopy(entry)
	if entryCopy == nil {
		return errors.New("an entry in no writer's stream")
	}
	if entry.BodyInvalid {
		// a newer build may read it
		return errors.New("an entry whose body this device can't read")
	}
	if recordMergeWithheld(entry, entryCopy) && !self.holdsBody(entryCopy) {
		return errors.New("an entry whose body its writer still holds back")
	}
	return nil
}

// Why the merge can't carry a deposit that waits in the source, nil for one it carries.
func (self *recordVaultMerge) depositUnmerged(header *StoredRecordHeader, signed []byte) error {
	if self.sourceHidden.hidesDeposited(header) {
		return errors.New("a deposit an erasure hides that nobody can vouch for")
	}
	return self.writerUnmerged(recordIdOf(header.Header.GetWriterSidecarId()), signed)
}

// Why the destination takes nothing of a writer of the source's, nil for one it takes, judged once by signed, any entry
// of the writer's that the source's state verified.
func (self *recordVaultMerge) writerUnmerged(writerId Id, signed []byte) error {
	reason, judged := self.writerIdUnmerged[writerId]
	if !judged {
		position := self.destinationAuth.Pin().GetVersion()
		_, _, reason = verifyRecordMergedEntry(self.destinationAuth, self.args.DestinationLogId, signed, &self.args.SourceLogId, position, self.vouched)
		self.writerIdUnmerged[writerId] = reason
	}
	return reason
}

// Counts entries of one writer that stay behind, the first of each writer in the log with its reason.
func (self *recordVaultMerge) leaveBehind(writerId Id, entryCount int, reason error) {
	writerCount := len(self.result.Behind)
	self.result.leaveBehind(writerId, entryCount)
	if writerCount < len(self.result.Behind) {
		self.log.Infof("[record]a vault's merge leaves entries of writer %s behind: %v", writerId, reason)
	}
}

// What the destination's reader finds, for the comparing pass.
type recordMergeCompared struct {
	// the leaves whose body stands there, or went there by an erasure
	held *recordMergeLeafSet
	// every leaf there, and the entry ids its erasures name
	destination *recordMergeMembership
}

// Reads the destination and keeps what missing asks of it.
func (self *recordVaultMerge) readCompared(ctx context.Context) (*recordMergeCompared, error) {
	snapshot, err := self.readLog(ctx, "destination", self.args.Destination, self.args.DestinationAuth, self.args.DestinationLogId)
	if err != nil {
		return nil, err
	}
	compared := &recordMergeCompared{held: self.newLeafSet()}
	for _, entry := range snapshot.ordered {
		if entry.Header == nil || entry.State == RecordEntryLost {
			// a checkpoint's leaf alone, whose entry this vault never had
			delete(snapshot.leafEntries, entry.Leaf)
			continue
		}
		// a merged header alone never had a slot here, so its missing key says nothing of an erasure
		slotted := slices.ContainsFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool { return entryCopy.SlotId != (Id{}) })
		if recordMergeKeyed(entry) || entry.State == RecordEntryHidden || entry.State.KeyGone() && slotted {
			if _, err := compared.held.add(ctx, entry.Leaf); err != nil {
				return nil, recordMergeCloseError(err, compared.held.close())
			}
		}
	}
	// without them the membership's erased ids are those the erasures name alone
	snapshot.ordered = nil
	compared.destination, err = self.membership(ctx, snapshot)
	if err != nil {
		return nil, recordMergeCloseError(err, compared.held.close())
	}
	return compared, nil
}

// Whether the destination lacks the source's entry at a leaf, its body where keyed says that there still is one: none is
// carried of an entry that was dropped, or of an erasure that names nothing (erasesNothing). The leaf and the id are the
// reader's: it empties an entry's header once it has them (applyReadEntry).
func (self *recordMergeCompared) missing(ctx context.Context, leaf [sha256.Size]byte, entryId Id, keyed bool) (bool, error) {
	held, err := self.held.has(ctx, leaf)
	if err == nil && !held && !keyed {
		held, err = self.destination.holds(ctx, leaf)
	}
	if err == nil && !held {
		held, err = self.destination.erased(ctx, entryId)
	}
	return !held, err
}

// Closes both indexes.
func (self *recordMergeCompared) close() error {
	return recordMergeCloseError(self.held.close(), self.destination.close())
}

// The comparing pass (record_merge.go's compare row).
func (self *recordVaultMerge) compare(ctx context.Context) (result *RecordVaultMergeResult, err error) {
	args := self.args
	if err := self.checkVaults(); err != nil {
		return nil, err
	}
	if !self.destinationAuth.Reads(args.DestinationLogId, args.SidecarId) {
		return nil, recordMergeRefused("this device reads no destination vault")
	}
	if err := self.openScratch(); err != nil {
		return nil, err
	}
	compared, err := self.readCompared(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err = recordMergeCloseError(err, compared.close()); err != nil {
			result = nil
		}
	}()
	source, firstCopy, err := self.readSource(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range source.ordered {
		if entry.Header == nil || entry.State == RecordEntryLost || entry.State.KeyGone() {
			continue
		}
		missing, err := compared.missing(ctx, entry.Leaf, entry.EntryId, entry.State != RecordEntryDropped && !self.erasesNothing(entry))
		if err != nil {
			return nil, err
		}
		if !missing {
			self.result.Held += 1
		} else if reason := self.unmerged(entry, firstCopy); reason != nil {
			self.leaveBehind(recordIdOf(entry.Header.Header.GetWriterSidecarId()), 1, reason)
		} else {
			self.result.Missing += 1
		}
	}
	membership, err := self.membership(ctx, source)
	if err != nil {
		return nil, err
	}
	err = self.carryDeposits(ctx, membership, func(header *StoredRecordHeader, entry *RecordDepositedEntry) error {
		missing, err := compared.missing(ctx, header.LeafHash(), recordIdOf(header.Header.GetEntryId()), header.Kind() != RecordKindErasure)
		if err != nil {
			return err
		}
		writerId := recordIdOf(header.Header.GetWriterSidecarId())
		if !missing {
			self.result.Held += 1
		} else if reason := self.depositUnmerged(header, entry.Signed); reason != nil {
			self.leaveBehind(writerId, 1, reason)
		} else {
			self.result.Missing += 1
		}
		return nil
	})
	if err := recordMergeCloseError(err, membership.close()); err != nil {
		return nil, err
	}
	return self.result, nil
}
