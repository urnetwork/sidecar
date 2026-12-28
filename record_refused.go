// What this device's ingest refused, kept on this device (RECORD.md section 5.4). A CONSUME deletes a deposit for good,
// and its depositor lets its own copy go with it, so an entry an ingester refuses is gone from everywhere. Most are
// honest: an agent worked offline, was removed meanwhile, and deposits too late.
//
//	kept     refused/<log>/<time>-<depositor>-<entry>-<reason>, a file for each entry whose header reads, sealed by the
//	         record's store and durable before the CONSUME that covers it; one that can't be written leaves its deposit
//	         standing. It holds the entry as deposited, with its key and salt, in a batch of its own (record_deposit.go)
//	limits   RefusedByteCount and RefusedEntryCount a log, and RefusedAge. Past them the depositor that holds the most
//	         loses its oldest, so one that floods the log pushes out its own. An entry past a quarter of the bytes is not
//	         kept
//	erased   an entry an erasure names goes at the next pass
//	use      shown to a person and nothing else: not in the log, in no search and in no agent's reading, and nothing
//	         starts, stops or is allowed by it. What the header says is the depositor's word, refused
//
// Every leg. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const recordRefusedDirectory = "refused"

// No refused entry of that id is kept.
var ErrRecordRefusedAbsent = errors.New("record refused entry absent")

// One entry this device's ingest refused.
type RecordRefusedEntry struct {
	LogId              Id
	DepositorSidecarId Id
	EntryId            Id
	// bad_entry or depositor_kind
	Reason SidecarRecordAlarm
	// When this device refused it, by its own clock.
	RefusedTimeMillis int64
	// What it takes on this device.
	ByteCount int64

	name string
}

// One depositor's refused entries of a log.
type RecordRefusedCount struct {
	DepositorSidecarId Id
	EntryCount         int
	// The newest of them, by when it was refused.
	NewestTimeMillis int64
}

// The store prefix of the refused entries of a log.
func recordRefusedPrefix(logId Id) string {
	return recordRefusedDirectory + "/" + recordChainIdText(logId) + "/"
}

// An entry's file name under recordRefusedPrefix: 13 digits, so names sort by time.
func recordRefusedName(entry *RecordRefusedEntry) string {
	return fmt.Sprintf("%013d-%s-%s-%s", entry.RefusedTimeMillis, recordChainIdText(entry.DepositorSidecarId), recordChainIdText(entry.EntryId), entry.Reason)
}

// Keeps an entry of depositorId's deposit that this device refused. An error leaves the deposit standing.
func (self *RecordIngester) keepRefused(logId Id, depositorId Id, entry *RecordDepositedEntry, reason SidecarRecordAlarm) error {
	byteCount := entry.Entry.Size()
	header, _, err := recordSignedHeader(entry.Signed)
	if err != nil || self.settings.RefusedByteCount/4 < byteCount {
		return nil
	}
	refused := &RecordRefusedEntry{
		LogId: logId, DepositorSidecarId: depositorId, EntryId: recordIdOf(header.Header.GetEntryId()), Reason: reason,
		RefusedTimeMillis: self.writer.clock.Now().UnixMilli(), ByteCount: byteCount,
	}
	refused.name = recordRefusedPrefix(logId) + recordRefusedName(refused)

	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	kept, err := self.refusedWithLock(logId)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(kept, func(held *RecordRefusedEntry) bool {
		return held.DepositorSidecarId == depositorId && held.EntryId == refused.EntryId
	}) {
		// a pass whose CONSUME didn't land refuses it again
		return nil
	}
	if err := self.writeRefused(refused.name, entry); err != nil {
		return err
	}
	for _, dropped := range recordRefusedOver(append(kept, refused), self.settings.RefusedEntryCount, self.settings.RefusedByteCount) {
		if err := self.writer.store.Remove(dropped.name); err != nil {
			return err
		}
	}
	return nil
}

// The entries to drop from kept, oldest first, so that the rest are within both limits: each time the oldest of the
// depositor that holds the most bytes.
func recordRefusedOver(kept []*RecordRefusedEntry, entryCount int, byteCount int64) []*RecordRefusedEntry {
	left := slices.Clone(kept)
	total := int64(0)
	depositorByteCounts := map[Id]int64{}
	for _, entry := range left {
		total += entry.ByteCount
		depositorByteCounts[entry.DepositorSidecarId] += entry.ByteCount
	}
	dropped := []*RecordRefusedEntry{}
	for entryCount < len(left) || byteCount < total {
		most := slices.MaxFunc(left, func(a *RecordRefusedEntry, b *RecordRefusedEntry) int {
			return cmp.Or(
				cmp.Compare(depositorByteCounts[a.DepositorSidecarId], depositorByteCounts[b.DepositorSidecarId]),
				a.DepositorSidecarId.Cmp(b.DepositorSidecarId),
			)
		}).DepositorSidecarId
		oldest := slices.IndexFunc(left, func(entry *RecordRefusedEntry) bool { return entry.DepositorSidecarId == most })
		entry := left[oldest]
		left = slices.Delete(left, oldest, oldest+1)
		total -= entry.ByteCount
		depositorByteCounts[most] -= entry.ByteCount
		dropped = append(dropped, entry)
	}
	return dropped
}

// Writes entry to name as a batch of one deposit, a chunk at a time.
func (self *RecordIngester) writeRefused(name string, entry *RecordDepositedEntry) error {
	tail := protowire.AppendTag(nil, recordDepositKeyField, protowire.BytesType)
	tail = protowire.AppendBytes(tail, entry.Key)
	tail = protowire.AppendTag(tail, recordDepositSaltField, protowire.BytesType)
	tail = protowire.AppendBytes(tail, entry.Salt)
	defer clear(tail)
	deposit := protowire.AppendTag(nil, recordDepositEntryField, protowire.BytesType)
	deposit = protowire.AppendVarint(deposit, uint64(entry.Entry.Size()))
	head := protowire.AppendTag(nil, recordDepositBatchEntriesField, protowire.BytesType)
	head = protowire.AppendVarint(head, uint64(len(deposit))+uint64(entry.Entry.Size())+uint64(len(tail)))

	writer, err := self.writer.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	reader := NewBlobReader(BlobConcat(BlobOf(append(head, deposit...)), entry.Entry, BlobOf(tail)))
	defer reader.Close()
	if _, err := io.Copy(writer, reader); err != nil {
		return err
	}
	return writer.Commit()
}

// logId's refused entries, oldest first, those past RefusedAge removed; under refusedLock.
func (self *RecordIngester) refusedWithLock(logId Id) ([]*RecordRefusedEntry, error) {
	prefix := recordRefusedPrefix(logId)
	files, err := self.writer.store.List(prefix)
	if err != nil {
		return nil, err
	}
	oldestMillis := self.writer.clock.Now().Add(-self.settings.RefusedAge).UnixMilli()
	kept := []*RecordRefusedEntry{}
	for _, file := range files {
		entry := recordRefusedParse(logId, file.Name, strings.TrimPrefix(file.Name, prefix), file.ByteCount)
		if entry == nil || entry.RefusedTimeMillis < oldestMillis {
			if err := self.writer.store.Remove(file.Name); err != nil {
				return nil, err
			}
			continue
		}
		kept = append(kept, entry)
	}
	return kept, nil
}

// The entry a file's name gives, nil for a name no version of this wrote.
func recordRefusedParse(logId Id, name string, text string, byteCount int64) *RecordRefusedEntry {
	parts := strings.SplitN(text, "-", 4)
	if len(parts) != 4 {
		return nil
	}
	millis, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return nil
	}
	depositorId, err := ParseId(parts[1])
	if err != nil {
		return nil
	}
	entryId, err := ParseId(parts[2])
	if err != nil {
		return nil
	}
	return &RecordRefusedEntry{
		LogId: logId, DepositorSidecarId: depositorId, EntryId: entryId, Reason: SidecarRecordAlarm(parts[3]), RefusedTimeMillis: millis,
		ByteCount: byteCount, name: name,
	}
}

// Drops what an erasure names since.
func (self *RecordIngester) dropErasedRefused(logId Id) error {
	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	kept, err := self.refusedWithLock(logId)
	if err != nil {
		return err
	}
	for _, entry := range kept {
		if !self.reader.Erased(logId, entry.EntryId) {
			continue
		}
		if err := self.writer.store.Remove(entry.name); err != nil {
			return err
		}
	}
	return nil
}

// The entries of logId this device refused and still keeps, oldest first.
func (self *RecordIngester) Refused(logId Id) ([]*RecordRefusedEntry, error) {
	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	return self.refusedWithLock(logId)
}

// Refused by depositor, in id order.
func (self *RecordIngester) RefusedCounts(logId Id) ([]*RecordRefusedCount, error) {
	kept, err := self.Refused(logId)
	if err != nil {
		return nil, err
	}
	counts := []*RecordRefusedCount{}
	for _, entry := range kept {
		index, ok := slices.BinarySearchFunc(counts, entry.DepositorSidecarId, func(count *RecordRefusedCount, id Id) int {
			return count.DepositorSidecarId.Cmp(id)
		})
		if !ok {
			counts = slices.Insert(counts, index, &RecordRefusedCount{DepositorSidecarId: entry.DepositorSidecarId})
		}
		counts[index].EntryCount += 1
		counts[index].NewestTimeMillis = max(counts[index].NewestTimeMillis, entry.RefusedTimeMillis)
	}
	return counts, nil
}

// A refused entry's header and its body's bytes, for a person to read. A body its header doesn't commit to is
// ErrRecordBodyInvalid, with the header.
func (self *RecordIngester) OpenRefused(logId Id, depositorId Id, entryId Id) (*StoredRecordHeader, []byte, error) {
	header, _, body, err := self.openRefused(logId, depositorId, entryId)
	return header, body, err
}

// A refused entry's fields as an export names them, for a person to read: nil for a body of a kind this build does not
// know, one that does not parse, and one its header doesn't commit to. An agent's signature inside it is not judged,
// since the entry was refused whoever signed it.
func (self *RecordIngester) RefusedFields(logId Id, depositorId Id, entryId Id) (*StoredRecordHeader, map[string]any, error) {
	header, version, body, err := self.openRefused(logId, depositorId, entryId)
	if errors.Is(err, ErrRecordBodyInvalid) && header != nil {
		return header, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if recordEntryVersionAgentSigned(version) {
		signed := &protocol.AgentSignedBody{}
		if err := proto.Unmarshal(body, signed); err != nil {
			return header, nil, nil
		}
		body = signed.GetBody()
	}
	return header, recordExportBodyFields(header.Kind(), body), nil
}

// The header, the entry's version and the bytes its header commits to, as OpenRefused answers them.
func (self *RecordIngester) openRefused(logId Id, depositorId Id, entryId Id) (*StoredRecordHeader, uint32, []byte, error) {
	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	kept, err := self.refusedWithLock(logId)
	if err != nil {
		return nil, 0, nil, err
	}
	index := slices.IndexFunc(kept, func(entry *RecordRefusedEntry) bool {
		return entry.DepositorSidecarId == depositorId && entry.EntryId == entryId
	})
	if index < 0 {
		return nil, 0, nil, fmt.Errorf("%w: %s", ErrRecordRefusedAbsent, entryId)
	}
	reader, err := self.writer.store.Open(kept[index].name)
	if err != nil {
		return nil, 0, nil, err
	}
	defer reader.Close()
	batch, err := CopyToBlob(self.writer.store, nil, reader, kept[index].ByteCount)
	if err != nil {
		return nil, 0, nil, err
	}
	defer batch.Close()
	entries, err := RecordDepositBatchParse(batch, self.settings.DepositByteCount)
	if err != nil {
		return nil, 0, nil, err
	}
	header, _, err := recordSignedHeader(entries[0].Signed)
	if err != nil {
		return nil, 0, nil, err
	}
	sealedBody, err := RecordStreamBytes(entries[0].SealedBody)
	if err != nil {
		return nil, 0, nil, err
	}
	entryBytes, err := RecordStreamBytes(entries[0].Entry)
	if err != nil {
		return nil, 0, nil, err
	}
	stored := &protocol.RecordEntry{}
	if err := proto.Unmarshal(entryBytes, stored); err != nil {
		return nil, 0, nil, fmt.Errorf("%w: a refused entry: %v", ErrRecordStoredInvalid, err)
	}
	body, err := RecordOpen(header, sealedBody, entries[0].Key, entries[0].Salt)
	return header, max(stored.GetVersion(), recordEntryVersion), body, err
}

// Drops every refused entry of depositorId's in logId, a person's word.
func (self *RecordIngester) ForgetRefused(logId Id, depositorId Id) error {
	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	kept, err := self.refusedWithLock(logId)
	if err != nil {
		return err
	}
	for _, entry := range kept {
		if entry.DepositorSidecarId != depositorId {
			continue
		}
		if err := self.writer.store.Remove(entry.name); err != nil {
			return err
		}
	}
	return nil
}
