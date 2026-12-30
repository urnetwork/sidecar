// Reconstruction (§11.7's reconstruction row): a verified file version's sealed fields opened, its chain's records read
// and opened, the deltas applied in order to the checkpoint, and the blob's oid and size checked against the sealed
// fields before a byte reaches the caller. A read bounded by its caller (EvsReadArgs.MaxByteCount) refuses a version
// past the bound by its sealed size before any record is read (owner decision 815).
//
// A chain is at most EvsChainMaxRecordCount records (a checkpoint and 16 diffs, PLAN.md:63), or a large file's 4 MiB
// chunk records in order. A segment record is read from two ranges, its segment's header and key block and the
// record itself, opened under fek and manifest of the segment header's generation, which the ladder reaches for a
// moved entry's older generation; a slot-keyed record opens its key from the slot under fek of the key's generation.
// An inline chain's first record opens with its own key block under fek of the push's generation. A record's key its
// slot no longer holds is one a committed ERASE destroyed, which reads as erased (ErrEvsErased), or one evs withheld,
// which alarms tamper, judged on the repo's ERASEs read after the slot (evs_read_erased.go).
//
// Nothing holds a whole file: each range a reply carries, each record's body and each intermediate result is a blob
// (blob.go), in memory and past its budget in the sealed local store in 64 KiB chunks, which serve a delta's random
// reads of its base (R-EVS-14, about 1.5 times the file in all). A read's blobs share one budget,
// EvsSettings.DeltaBaseMemoryByteCount: the ranges its replies carry, its later rounds' among them, and the results its
// chain makes, so a chain of many records holds no more in memory than one bound in all, and a blob past what is left
// goes to the store whole, never held twice; a range, and a delta's base, are read through a reader that keeps the
// chunk it read last, so a frame across a chunk's end or a delta's copies from its base read each chunk once; and the
// result's oid, and a versionless version's SHA-256, are taken as the chain writes it, so it is read back once, to the
// caller. TestEvsReadWorkingSetStaysUnder4MiB holds a read to §11.15's 4 MiB (owner decisions 814 and 815). A range
// evs did not carry in the read's reply is fetched in one more round; one evs answers missing on the path's newest
// version raises evs_alarm missing_segment. A malformed delta is tampering, ErrEvsSealInvalid with evs_alarm tamper;
// the local store failing under a blob is an error, never a refusal (evsApplyDiff).
//
// On every leg. Not safe for concurrent use: one reconstruction at a time per read.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A diff chain's bound: a checkpoint and N = 16 diffs (§11.7's checkpoint rule (1)).
const EvsChainMaxRecordCount = 17

// v0's file cap (§11.7's large files): the most a reconstruction produces.
const EvsFileMaxByteCount = 2 * 1024 * 1024 * 1024

// The bytes a segment record's open needs ahead of the record: the public header and a general repo's key block.
const evsSegmentKeyedHeaderByteCount = EvsSegmentHeaderByteCount + EvsWrappedKeyByteCount

// evs answered a needed object missing.
var ErrEvsObjectMissing = errors.New("evs: object missing")

// A version whose key a committed ERASE destroyed (§11.12): it reads as erased, nothing of it shown and no alarm
// raised (evs_read_erased.go).
var ErrEvsErased = errors.New("evs: a version whose key an ERASE destroyed")

// A record's key its slot does not hold, by the slot and key index the record names: one a committed ERASE destroyed,
// or one evs withheld, which reconstructContent judges (slotKeyGone). To a caller that does not judge it, it is
// ErrEvsSealInvalid, as it always was.
type evsSlotKeyGoneError struct {
	slotId   Id
	keyIndex uint16
}

// The bad seal's text, naming no slot.
func (self *evsSlotKeyGoneError) Error() string {
	return fmt.Sprintf("%v: a slot without the record's key", ErrEvsSealInvalid)
}

// ErrEvsSealInvalid, so a caller that does not judge the key finds the bad seal it always found.
func (self *evsSlotKeyGoneError) Unwrap() error {
	return ErrEvsSealInvalid
}

// A read's judge of a record's key its slot no longer holds.
type evsErasureJudge interface {
	// Whether a committed ERASE names slotId's key at keyIndex, judged on the repo's ERASEs read after the slot.
	namesKey(ctx context.Context, repo *EvsRepo, slotId Id, keyIndex uint16) (bool, error)
}

// Makes a read's judge: evs_read_erased.go's, which its init registers. nil on the forwarding role's legs, which read
// no erasure ref, so that there every key gone from its slot is one evs withheld, as before: a deliberate seam
// (QD-1145; check/legs_closure_test.go's iosExtensionLegSeams). Written only by init, and by a test standing in a
// judge of its own for its length (evs_export_erased_test.go's evsTestEraseJudged).
var newEvsErasureJudge func() evsErasureJudge

// The read's judge of keys gone from their slots, made at the first one: nil on the forwarding role's legs.
func (self *evsReadKeys) erasureJudge() evsErasureJudge {
	if self.erasures == nil && newEvsErasureJudge != nil {
		self.erasures = newEvsErasureJudge()
	}
	return self.erasures
}

// What a record's key gone from its slot comes to: ErrEvsErased, with no alarm, where a committed ERASE names it on
// the repo's ERASEs read after the slot was (evs_read_erased.go); else a key evs withheld, which alarms tamper. With no
// judge, on the forwarding role's legs, every key gone is withheld.
func (self *EvsRepo) slotKeyGone(ctx context.Context, result *evsReadResult, gone *evsSlotKeyGoneError) error {
	if result.keys != nil {
		if judge := result.keys.erasureJudge(); judge != nil {
			erased, err := judge.namesKey(ctx, self, gone.slotId, gone.keyIndex)
			if err != nil {
				return err
			}
			if erased {
				return ErrEvsErased
			}
		}
	}
	self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
	return gone
}

// One object range a reply carried, by kind, id and the offset it starts at.
type evsReadObjectKey struct {
	kind   protocol.EvsReadObjectKind
	id     string
	number uint64
	offset uint32
}

// A budget of the client's for one operation's blobs (a read, a plan, a push): EvsSettings.DeltaBaseMemoryByteCount,
// 1 MiB (BlobBudget; owner decision 814).
func (self *EvsClient) newBlobBudget() *BlobBudget {
	return NewBlobBudget(self.settings.DeltaBaseMemoryByteCount)
}

// The objects a read's replies carried, each a blob in the read's one budget, which the results its chains make share,
// so a chain's many records and what they make hold no more in memory than one bound in all (R-EVS-14, owner decision
// 814). The object a reply's frames still extend is a writer until the next object starts or the reply ends (finish).
type evsReadObjects struct {
	client  *EvsClient
	budget  *BlobBudget
	objects map[evsReadObjectKey]*Blob
	missing map[string]bool
	// the object continued frames extend: its key, its writer, and where it ends
	last    evsReadObjectKey
	writer  *BlobWriter
	lastEnd int64
}

// An empty set of a read's objects, in a budget of its own.
func newEvsReadObjects(client *EvsClient) *evsReadObjects {
	return newEvsReadObjectsWithin(client, nil)
}

// An empty set of a read's objects in budget, an earlier round's, so a read's rounds share one; nil for one of its own.
func newEvsReadObjectsWithin(client *EvsClient, budget *BlobBudget) *evsReadObjects {
	if budget == nil {
		budget = client.newBlobBudget()
	}
	return &evsReadObjects{client: client, budget: budget, objects: map[evsReadObjectKey]*Blob{}, missing: map[string]bool{}}
}

// The budget the read's blobs share; nil for a result that holds no objects, whose blobs take budgets of their own.
func (self *evsReadObjects) blobBudget() *BlobBudget {
	if self == nil {
		return nil
	}
	return self.budget
}

// Takes one object frame: a new range, the next slice of the last one, or a missing object.
func (self *evsReadObjects) add(object *protocol.EvsReadObject) error {
	id := hex.EncodeToString(object.GetId())
	if object.GetMissing() {
		self.missing[id] = true
		return nil
	}
	key := evsReadObjectKey{kind: object.GetKind(), id: id, number: object.GetNumber(), offset: object.GetOffset()}
	if self.writer != nil && self.last.kind == key.kind && self.last.id == key.id && self.last.number == key.number &&
		int64(object.GetOffset()) == self.lastEnd {
		if _, err := self.writer.Write(object.GetBody()); err != nil {
			return err
		}
		self.lastEnd += int64(len(object.GetBody()))
		return nil
	}
	if err := self.finish(); err != nil {
		return err
	}
	self.writer = NewBlobWriter(self.client.args.Store, self.budget)
	if _, err := self.writer.Write(object.GetBody()); err != nil {
		return err
	}
	self.last = key
	self.lastEnd = int64(object.GetOffset()) + int64(len(object.GetBody()))
	return nil
}

// Seals the object the last frames extended into its blob, as the next object's start does: a reply's end calls it.
func (self *evsReadObjects) finish() error {
	if self.writer == nil {
		return nil
	}
	writer := self.writer
	self.writer = nil
	blob, err := writer.Blob()
	if err != nil {
		return err
	}
	self.keep(self.last, blob)
	return nil
}

// Holds blob under key. A segment's bytes never change, and a reply may carry two ranges of one that start alike, its
// header's and its first record's (§11.9's aligned ranges), so the longer of the two stands whichever came last. Any
// other object is replaced by the later one.
func (self *evsReadObjects) keep(key evsReadObjectKey, blob *Blob) {
	if held := self.objects[key]; held != nil {
		if key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT && blob.Size() < held.Size() {
			blob.Close()
			return
		}
		held.Close()
	}
	self.objects[key] = blob
}

// Takes a later round's objects and missing ones, each held as its own reply's are (keep).
func (self *evsReadObjects) merge(other *evsReadObjects) {
	for key, blob := range other.objects {
		self.keep(key, blob)
	}
	other.objects = map[evsReadObjectKey]*Blob{}
	for id := range other.missing {
		self.missing[id] = true
	}
}

// The bytes [offset, offset+length) of a segment, from a range a reply carried that holds them, read through one chunk
// of its blob at a time.
func (self *evsReadObjects) segmentRange(segmentId []byte, offset uint32, length uint32) (*BlobReader, bool) {
	id := hex.EncodeToString(segmentId)
	for key, blob := range self.objects {
		if key.kind != protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT || key.id != id {
			continue
		}
		if key.offset <= offset && int64(offset)+int64(length) <= int64(key.offset)+blob.Size() {
			return NewBlobReader(BlobSection(blob, int64(offset-key.offset), int64(length))), true
		}
	}
	return nil, false
}

// Drops everything but the ranges of the segments chain names, whose bytes never change, for the next file of one push:
// a slot is read again for each, since an erasure takes a key out of it.
func (self *evsReadObjects) keepSegments(chain []*protocol.EvsLocator) {
	named := map[string]bool{}
	for _, locator := range chain {
		named[hex.EncodeToString(locator.GetId())] = true
	}
	for key, blob := range self.objects {
		if key.kind != protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT || !named[key.id] {
			blob.Close()
			delete(self.objects, key)
		}
	}
	clear(self.missing)
}

// The set entry's version alone needs of this one, sharing its blobs, which stay this set's to close: another object the
// version's reader adds is the given set's own.
func (self *evsReadObjects) of(entry *protocol.EvsEntryVersion) *evsReadObjects {
	named := map[string]bool{}
	for _, slotId := range entry.GetSlotIds() {
		named[hex.EncodeToString(slotId)] = true
	}
	one := newEvsReadObjectsWithin(self.client, self.budget)
	for key, blob := range self.objects {
		if named[key.id] || key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT && slices.ContainsFunc(entry.GetChain(), func(locator *protocol.EvsLocator) bool {
			// the segment's header, or the record or a part of it
			through := int64(key.offset) + blob.Size()
			return hex.EncodeToString(locator.GetId()) == key.id &&
				(key.offset == 0 || int64(locator.GetOffset()) < through && int64(key.offset) < int64(locator.GetOffset())+int64(locator.GetLength()))
		}) {
			one.objects[key] = blob
		}
	}
	maps.Copy(one.missing, self.missing)
	return one
}

// Drops what this set holds of its own beside shared's blobs.
func (self *evsReadObjects) closeBeside(shared *evsReadObjects) {
	for key, blob := range self.objects {
		if shared.objects[key] == blob {
			delete(self.objects, key)
		}
	}
	self.close()
}

// Whether a reply carried a slot.
func (self *evsReadObjects) holdsSlot(slotId []byte) bool {
	return self.objects[evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, id: hex.EncodeToString(slotId)}] != nil
}

// A slot's object bytes, when a reply carried them.
func (self *evsReadObjects) slot(slotId []byte) ([]byte, bool) {
	blob, ok := self.objects[evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, id: hex.EncodeToString(slotId)}]
	if !ok {
		return nil, false
	}
	slotBytes, err := io.ReadAll(blob.Reader())
	return slotBytes, err == nil
}

// Drops every blob, and the object still being written.
func (self *evsReadObjects) close() {
	if self == nil {
		return
	}
	if self.writer != nil {
		self.writer.Abort()
		self.writer = nil
	}
	for _, blob := range self.objects {
		blob.Close()
	}
	self.objects = map[evsReadObjectKey]*Blob{}
}

// The read path a verified reply answers, nil when the result does not hold it.
func (self *evsReadResult) pathOf(verified *EvsVerifiedPath) *evsReadPath {
	for index, reply := range self.replies {
		if reply == verified && index < len(self.paths) {
			return self.paths[index]
		}
	}
	return nil
}

// The ranges that open a locator's record: its segment's header and the record, or a staged segment whole. None for a
// record that the entry itself holds.
func evsLocatorRanges(locator *protocol.EvsLocator) ([]*protocol.EvsReadRange, error) {
	headerByteCount := uint32(evsSegmentKeyedHeaderByteCount)
	switch protocol.EvsLocatorKind(locator.GetKind()) {
	case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT:
	case protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
		headerByteCount = evsKind5KeyedRecordOffset
	default:
		return nil, nil
	}
	if locator.GetStaged() {
		// at most 16 KiB, served whole from its push's record or from seg/
		through := uint64(locator.GetOffset()) + uint64(locator.GetLength())
		if EvsStagedSegmentMaxByteCount < through {
			return nil, fmt.Errorf("%w: a staged locator past %d bytes", ErrEvsEntryRefused, EvsStagedSegmentMaxByteCount)
		}
		return []*protocol.EvsReadRange{{SegmentId: locator.GetId(), Offset: 0, Length: uint32(through)}}, nil
	}
	return []*protocol.EvsReadRange{
		{SegmentId: locator.GetId(), Offset: 0, Length: headerByteCount},
		{SegmentId: locator.GetId(), Offset: locator.GetOffset(), Length: locator.GetLength()},
	}, nil
}

// Fetches the ranges and slots a version's chain needs that the reply did not carry, in one more round.
func (self *EvsRepo) fetchMissing(ctx context.Context, result *evsReadResult, entry *protocol.EvsEntryVersion) error {
	return self.fetchVersionMissing(ctx, result, entry, nil)
}

// fetchMissing for the version verified answers. A versionless version's rounds name its path at that version beside
// their ranges: evs finds a staged segment in the push record of a version the request names, and answers the path
// `collected` once it is replaced, which marks the version's kind-5 segments missing here for the reader's gone row to
// decide (evs_read_versionless.go). The state is read unverified, and only ever sends the reader to a fresh, verified
// read.
func (self *EvsRepo) fetchVersionMissing(ctx context.Context, result *evsReadResult, entry *protocol.EvsEntryVersion, verified *EvsVerifiedPath) error {
	var named []*protocol.EvsReadPath
	if verified != nil && entry.GetVersioning() != 0 {
		if read := result.pathOf(verified); read != nil && 0 < len(read.epochPaths) {
			named = []*protocol.EvsReadPath{{TokenPaths: read.epochPaths, Version: entry.GetVersion(), CommitVersion: verified.CommitVersion}}
		}
	}
	missing := &evsReadMissing{}
	if err := missing.add(result.objects, entry); err != nil {
		return err
	}
	return self.fetchObjects(ctx, result, missing, named, entry.GetChain(), verified)
}

// The ranges and slots a read's versions need that its objects do not hold.
type evsReadMissing struct {
	ranges  []*protocol.EvsReadRange
	slotIds [][]byte
}

// Adds what entry's chain needs past what objects holds and what is asked for already: the records of a chain, and of
// one push's files, may lie in one segment, whose header is then asked for once.
func (self *evsReadMissing) add(objects *evsReadObjects, entry *protocol.EvsEntryVersion) error {
	want := func(segmentId []byte, offset uint32, length uint32) {
		if _, ok := objects.segmentRange(segmentId, offset, length); ok || slices.ContainsFunc(self.ranges, func(wanted *protocol.EvsReadRange) bool {
			return bytes.Equal(wanted.GetSegmentId(), segmentId) && wanted.GetOffset() == offset && wanted.GetLength() == length
		}) {
			return
		}
		self.ranges = append(self.ranges, &protocol.EvsReadRange{SegmentId: segmentId, Offset: offset, Length: length})
	}
	for _, locator := range entry.GetChain() {
		needed, err := evsLocatorRanges(locator)
		if err != nil {
			return err
		}
		for _, readRange := range needed {
			want(readRange.GetSegmentId(), readRange.GetOffset(), readRange.GetLength())
		}
	}
	for _, slotId := range entry.GetSlotIds() {
		if objects.holdsSlot(slotId) || slices.ContainsFunc(self.slotIds, func(wanted []byte) bool { return bytes.Equal(wanted, slotId) }) {
			continue
		}
		self.slotIds = append(self.slotIds, slotId)
	}
	return nil
}

// Asks for ranges of one segment less than gapByteCount apart as one, whose bytes then hold what lies between: evs sends
// each range in whole blocks, so records of one block asked for apart come with the block each.
func (self *evsReadMissing) join(gapByteCount int64) {
	slices.SortFunc(self.ranges, func(a *protocol.EvsReadRange, b *protocol.EvsReadRange) int {
		return cmp.Or(bytes.Compare(a.GetSegmentId(), b.GetSegmentId()), cmp.Compare(a.GetOffset(), b.GetOffset()))
	})
	joined := []*protocol.EvsReadRange{}
	for _, next := range self.ranges {
		if 0 < len(joined) {
			last := joined[len(joined)-1]
			through, nextThrough := int64(last.GetOffset())+int64(last.GetLength()), int64(next.GetOffset())+int64(next.GetLength())
			joinedByteCount := max(through, nextThrough) - int64(last.GetOffset())
			if bytes.Equal(last.GetSegmentId(), next.GetSegmentId()) && int64(next.GetOffset())-through < gapByteCount && joinedByteCount <= EvsReadMaxRangeByteCount {
				last.Length = uint32(joinedByteCount)
				continue
			}
		}
		joined = append(joined, next)
	}
	self.ranges = joined
}

// Fetches missing into result's objects, its rounds naming named beside their ranges. chain is the versionless version's
// whose replacement a round may tell of, and verified what answers it (fetchVersionMissing); nil for others, whose
// rounds name no path.
func (self *EvsRepo) fetchObjects(ctx context.Context, result *evsReadResult, missing *evsReadMissing, named []*protocol.EvsReadPath, chain []*protocol.EvsLocator, verified *EvsVerifiedPath) error {
	// a round takes at most 64 ranges of at most 32 MiB in all (§11.9's request row), so a file past that, a chunked
	// one of up to 2 GiB, fetches in rounds; the slots go with the first
	requests := []*protocol.EvsReadRequest{}
	var request *protocol.EvsReadRequest
	requestByteCount := uint64(0)
	for _, readRange := range missing.ranges {
		if request == nil || EvsReadMaxRangeCount <= len(request.Ranges) || EvsReadMaxRangeByteCount < requestByteCount+uint64(readRange.GetLength()) {
			request = &protocol.EvsReadRequest{RefId: result.refId.Bytes(), PinVersion: result.head.Version, Paths: named}
			requests = append(requests, request)
			requestByteCount = 0
		}
		request.Ranges = append(request.Ranges, readRange)
		requestByteCount += uint64(readRange.GetLength())
	}
	if 0 < len(missing.slotIds) {
		if len(requests) == 0 {
			requests = append(requests, &protocol.EvsReadRequest{RefId: result.refId.Bytes(), PinVersion: result.head.Version})
		}
		requests[0].SlotIds = missing.slotIds
	}
	for _, request := range requests {
		// a round's ranges in the read's one budget
		reply, objects, err := self.readVersionRound(ctx, result, request, verified)
		if err != nil {
			return err
		}
		for _, pathReply := range reply.paths {
			if pathReply.GetState() != protocol.EvsReadPathState_EVS_READ_PATH_COLLECTED {
				continue
			}
			for _, locator := range chain {
				if protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT {
					result.objects.missing[hex.EncodeToString(locator.GetId())] = true
				}
			}
		}
		result.objects.merge(objects)
	}
	return nil
}

// One round of the ranges and slots of the version verified answers. Where the path epoch moved since that version was
// read, as it does after a device's removal, the request names no token path in the head's current epoch: evs answers
// the path stale_epoch and serves none of its staged segments, which says nothing of whether they stand. The round is
// then asked again on this head (DESIGN-DETAILS 9.2.4), the path named in the epochs a fresh read of it gives, at most
// ReadStaleRetryCount times, past which it is ErrEvsReadStale.
func (self *EvsRepo) readVersionRound(ctx context.Context, result *evsReadResult, request *protocol.EvsReadRequest, verified *EvsVerifiedPath) (*evsReadReply, *evsReadObjects, error) {
	for staleCount := 0; ; staleCount += 1 {
		reply, objects, err := self.postContentRound(ctx, request, result.objects.blobBudget())
		if err != nil {
			return nil, nil, err
		}
		if !slices.ContainsFunc(reply.paths, (*protocol.EvsReadPathReply).GetStaleEpoch) {
			return reply, objects, nil
		}
		objects.close()
		if self.client.settings.ReadStaleRetryCount <= staleCount {
			return nil, nil, fmt.Errorf("%w: a version's content, its path's epoch moving at each round", ErrEvsReadStale)
		}
		read := result.pathOf(verified)
		again := &evsReadPath{path: read.path, token: read.token}
		fresh, err := self.readPaths(ctx, result.refId, []*evsReadPath{again}, true)
		if err != nil {
			return nil, nil, err
		}
		fresh.objects.close()
		if len(again.epochPaths) == 0 {
			// the path is in none: its staged segments answer missing, and the gone row decides
			request.Paths = nil
			continue
		}
		request.Paths[0].TokenPaths = again.epochPaths
	}
}

// One request of a version's content, at the head it was verified on, which request names as its pin. Where the reply has all of
// it, a head no older than that one asks for no import (evs_imported.go's ask row), though another read raised the pin
// meanwhile. Where something is missing the version may be of a history lost, so the pin held by now is what counts.
func (self *EvsRepo) postContentRound(ctx context.Context, request *protocol.EvsReadRequest, budget *BlobBudget) (*evsReadReply, *evsReadObjects, error) {
	reply, objects, err := self.client.fetchReadWithin(ctx, self.repoId, request, budget)
	if err != nil {
		return nil, nil, err
	}
	var known *evsReadKnown
	if len(objects.missing) == 0 {
		known = &evsReadKnown{pinVersion: request.GetPinVersion()}
	}
	if err := self.client.settleImportServed(ctx, self.repoId, request, reply, known); err != nil {
		objects.close()
		return nil, nil, err
	}
	return reply, objects, nil
}

// §11.9's request row: one read names at most 64 ranges, of at most 32 MiB in all.
const (
	EvsReadMaxRangeCount     = 64
	EvsReadMaxRangeByteCount = 32 * 1024 * 1024
)

// Rebuilds a verified file version into out, after the receipt gate and with its oid and size checked first.
func (self *EvsRepo) reconstruct(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, out io.Writer) (*EvsFileInfo, error) {
	info := evsFileInfoOf(result.refId, result.head, verified)
	content, fields, oid, err := self.reconstructContent(ctx, result, verified, nil)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	if err := self.checkMailRead(ctx, result, verified, content); err != nil {
		return nil, err
	}
	if _, err := self.client.http.endpointFor(ctx); err != nil {
		return nil, err
	}
	if _, err := io.Copy(out, content.Reader()); err != nil {
		return nil, err
	}
	if result.searchText != nil {
		result.searchText(info.Version, content)
	}
	info.Mode = fields.GetMode()
	info.GitOid = oid
	info.Size = fields.GetSize()
	return info, nil
}

// A verified file version's content in a blob the caller closes, in the read's budget, after the receipt gate (unless
// the read is exempt from it, evsReadResult's receiptExempt), its size and oid checked against its sealed fields, which
// it gives with the oid. onRecord, when set, sees each record's opened header and locator in chain order, which the
// write planner reads the chain's facts from.
func (self *EvsRepo) reconstructContent(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, onRecord func(header *EvsRecordHeader, locator *protocol.EvsLocator)) (*Blob, *protocol.EvsSealedFields, EvsGitOid, error) {
	fields, fileId, err := self.versionFields(ctx, result, verified)
	if err != nil {
		return nil, nil, EvsGitOid{}, err
	}
	if len(verified.Entry.GetChain()) == 0 {
		// a gitlink: no content, and the linked commit's oid, which EvsOpenFields held to SHA-1's 20 bytes
		return BlobOf(nil), fields, EvsGitOid(fields.GetGitOid()), nil
	}
	if 0 < result.maxByteCount && uint64(result.maxByteCount) < fields.GetSize() {
		// past the read's bound by its sealed size: no record of its chain fetched or read (EvsReadArgs.MaxByteCount)
		info := evsFileInfoOf(result.refId, result.head, verified)
		info.Mode, info.Size = fields.GetMode(), fields.GetSize()
		return nil, nil, EvsGitOid{}, &EvsReadTooLargeError{Info: info, text: fmt.Sprintf("%v: %d bytes, past %d", ErrEvsReadTooLarge, fields.GetSize(), result.maxByteCount)}
	}
	if sharing := self.client.sharing; sharing != nil && result.shares && onRecord == nil {
		content, oid, shared, err := sharing.content(ctx, self, result, verified, fields, fileId)
		if err != nil {
			return nil, nil, EvsGitOid{}, err
		}
		if shared {
			testHookBarrier("evs.reconstruct.opened", self.client.openedKey(oid))
			return content, fields, oid, nil
		}
	}
	content, oid, err := self.versionContent(ctx, result, verified, fields, fileId, onRecord)
	if err != nil {
		return nil, nil, EvsGitOid{}, err
	}
	testHookBarrier("evs.reconstruct.opened", self.client.openedKey(oid))
	return content, fields, oid, nil
}

// reconstructContent past the caller's own gates (versionFields and the size bound): the chain fetched, opened and
// checked against the fields. The caller closes the content.
func (self *EvsRepo) versionContent(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath, fields *protocol.EvsSealedFields, fileId Id, onRecord func(header *EvsRecordHeader, locator *protocol.EvsLocator)) (*Blob, EvsGitOid, error) {
	entry, push := verified.Entry, verified.Statement.Push
	if err := self.fetchVersionMissing(ctx, result, entry, verified); err != nil {
		return nil, EvsGitOid{}, err
	}
	content, hashes, err := self.applyChain(ctx, result, push, entry, fileId, fields, onRecord)
	if err != nil {
		var gone *evsSlotKeyGoneError
		if errors.As(err, &gone) {
			// a key gone from its slot: erased where a committed ERASE names it, else withheld
			return nil, EvsGitOid{}, self.slotKeyGone(ctx, result, gone)
		}
		var missing bool
		missing = errors.Is(err, ErrEvsObjectMissing)
		if missing && verified.Drop != nil {
			// a listed version's 404 reads it dropped, with no alarm (§11.7's states row)
			return nil, EvsGitOid{}, evsDroppedError(verified.Drop)
		}
		if missing && entry.GetVersioning() != 0 {
			// a versionless version's 404: never an alarm before the fresh head read (§11.7's reads row)
			return nil, EvsGitOid{}, self.versionlessGone(ctx, result, verified)
		}
		if missing && result.head != nil && result.head.ask != nil && self.client.pins.fellSince(self.repoId, result.refId, result.head.ask) {
			// another read settled an import, or took a re-seed, since this one's head was read: the version may be of
			// the history lost, whose content the store in use need not hold
			return nil, EvsGitOid{}, errEvsRoundStale
		}
		if missing {
			self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmMissingSegment, "", nil)
		} else if errors.Is(err, ErrEvsSealInvalid) {
			self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		}
		return nil, EvsGitOid{}, err
	}
	if uint64(content.Size()) != fields.GetSize() {
		content.Close()
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, EvsGitOid{}, fmt.Errorf("%w: content of %d bytes where its fields say %d", ErrEvsSealInvalid, content.Size(), fields.GetSize())
	}
	// the size checked, the blob hash over it is the content's oid
	oid := EvsGitOid(hashes.blob.Sum(nil))
	if fields.GetOidKind() != protocol.EvsOidKind_EVS_OID_SHA1 || !bytes.Equal(oid[:], fields.GetGitOid()) {
		content.Close()
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, EvsGitOid{}, fmt.Errorf("%w: content whose oid is not its fields'", ErrEvsSealInvalid)
	}
	if entry.GetVersioning() != 0 {
		// a versionless version has no chain of earlier records to hold it to: its whole plaintext's SHA-256 does
		if !bytes.Equal(hashes.content.Sum(nil), fields.GetContentSha256()) {
			content.Close()
			self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
			return nil, EvsGitOid{}, fmt.Errorf("%w: content whose SHA-256 is not its fields'", ErrEvsSealInvalid)
		}
	}
	return content, oid, nil
}

// <device>:<oid>, which tells a test the content each device opened, and so what a search left unread. A client that
// reads by a share has no device of its own.
func (self *EvsClient) openedKey(oid EvsGitOid) string {
	key := hex.EncodeToString(oid[:])
	if self.args.Identity == nil {
		return key
	}
	identity := self.args.Identity()
	if identity == nil {
		return key
	}
	return identity.SidecarId.String() + ":" + key
}

// A verified file version's sealed fields and file id, through every check reconstructContent makes before it fetches
// a byte of the content: a mailbox's vault/ file, which only its own readers open (mail_vault_gate.go), what the
// guard of an agent's call refuses it (evs_content_guard.go), a replaced
// versionless version's gone row, a dropped version's refusal, the receipt gate (unless the read is exempt), and the
// fields opened under the push's generation, a gitlink's held to its mode and size, as an empty chain's, and no
// gitlink under a chain; a gitlink has no file id. Lookup confirms a write by these fields' oid alone (evs_lookup.go;
// owner decision 815).
func (self *EvsRepo) versionFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*protocol.EvsSealedFields, Id, error) {
	if err := self.checkMailVaultRead(ctx, result, verified); err != nil {
		return nil, Id{}, err
	}
	if err := self.admitVersion(ctx, result, verified); err != nil {
		return nil, Id{}, err
	}
	if verified.Collected {
		// evs answers that it holds none of this replaced versionless version's content, which asking for would read
		// as a missing segment: the gone row decides what that comes to
		return nil, Id{}, self.versionlessGone(ctx, result, verified)
	}
	if verified.Drop.Dropped(self.client.clock.Now()) {
		// a version a checked DROP took: nothing fetched or shown (§11.7's states row), the drop named
		return nil, Id{}, evsDroppedError(verified.Drop)
	}
	if verified.Lacking != nil {
		// a version a re-seed brought back without its content (evs_read_lacking.go)
		return nil, Id{}, self.lackingError(result, verified)
	}
	entry := verified.Entry
	push := verified.Statement.Push
	chain := entry.GetChain()
	if len(chain) == 0 {
		// a gitlink's, mode 160000, size 0 and the link's oid, and no other file's (DESIGN-DETAILS 8.2.2's gitlink row)
		fields, err := self.gitlinkFields(ctx, result, verified)
		return fields, Id{}, err
	}
	objectIds := [][]byte{}
	for _, locator := range chain {
		if len(locator.GetId()) != 0 {
			objectIds = append(objectIds, locator.GetId())
		}
	}
	objectIds = append(objectIds, entry.GetSlotIds()...)
	if result.searchReceipt != nil {
		objectIds = [][]byte{result.searchReceipt[:]}
	}
	if !result.receiptExempt {
		if err := self.client.preDecrypt(ctx, self.repoId, result.refId, objectIds); err != nil {
			return nil, Id{}, err
		}
	}
	keys := result.keys
	manifest, err := keys.manifest(ctx, push.GetGeneration())
	if err != nil {
		return nil, Id{}, err
	}
	var fields *protocol.EvsSealedFields
	if entry.GetVersioning() == 0 {
		fields, err = EvsOpenFields(manifest, entry.GetSealedFields())
	} else {
		// a versionless version's fields carry its content_sha256
		fields, err = EvsOpenFieldsFormat2(manifest, entry.GetSealedFields(), entry.GetVersioning())
	}
	if err != nil {
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, Id{}, err
	}
	fileId, err := IdFromBytes(fields.GetFileId())
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: a file id", ErrEvsSealInvalid)
	}
	if fields.GetMode() == EvsGitModeGitlink {
		// a gitlink has no content, so a chain under one is tampering
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, Id{}, fmt.Errorf("%w: a gitlink with a chain", ErrEvsSealInvalid)
	}
	return fields, fileId, nil
}

// What a versionless version's `collected` or missing content comes to, by the format-2 reader's gone row
// (evs_read_versionless.go); a client with no such reader takes it as format 1 takes a missing object. Never nil.
func (self *EvsRepo) versionlessGone(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) error {
	reader := self.client.format2Reader()
	if reader == nil {
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmMissingSegment, "", nil)
		return ErrEvsObjectMissing
	}
	return reader.contentGone(ctx, self, result, verified)
}

// A file version with an empty chain: a gitlink, its sealed mode 160000, size 0 and the linked commit's oid, which
// reconstructContent gives as its content's oid over an empty blob. Any other mode, or a size, under an empty chain is
// tampering, which evs cannot see (DESIGN-DETAILS 8.2.2's gitlink row).
func (self *EvsRepo) gitlinkFields(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*protocol.EvsSealedFields, error) {
	manifest, err := result.keys.manifest(ctx, verified.Statement.Push.GetGeneration())
	if err != nil {
		return nil, err
	}
	fields, err := EvsOpenFields(manifest, verified.Entry.GetSealedFields())
	if err != nil {
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, err
	}
	if fields.GetMode() != EvsGitModeGitlink || fields.GetSize() != 0 {
		self.client.alarm(self.repoId, result.refId, SidecarEvsAlarmTamper, "", nil)
		return nil, fmt.Errorf("%w: an empty chain under mode %o", ErrEvsSealInvalid, fields.GetMode())
	}
	return fields, nil
}

// The hashes of one result of a chain, taken as it is written: its git blob hash under the size its fields give, which
// is its oid once its size is checked to be that, and a versionless version's whole SHA-256 (nil for another).
type evsChainHashes struct {
	blob    hash.Hash
	content hash.Hash
}

// A result's hashes, empty, for a version of fields.
func newEvsChainHashes(entry *protocol.EvsEntryVersion, fields *protocol.EvsSealedFields) *evsChainHashes {
	hashes := &evsChainHashes{blob: newEvsGitObjectHash(evsGitBlobKind, int64(fields.GetSize()))}
	if entry.GetVersioning() != 0 {
		hashes.content = sha256.New()
	}
	return hashes
}

// The hashes take what is written to out as it is written.
func (self *evsChainHashes) writer(out io.Writer) io.Writer {
	if self.content == nil {
		return io.MultiWriter(out, self.blob)
	}
	return io.MultiWriter(out, self.blob, self.content)
}

// Runs a chain into a blob in the read's budget, its result's hashes taken as it is written (evsChainHashes), so the
// result is read back once, to its caller: a checkpoint then each diff on the result before it, its base read through
// one chunk at a time, or chunks one after another into one writer.
func (self *EvsRepo) applyChain(ctx context.Context, result *evsReadResult, push *protocol.EvsPush, entry *protocol.EvsEntryVersion, fileId Id, fields *protocol.EvsSealedFields, onRecord func(header *EvsRecordHeader, locator *protocol.EvsLocator)) (*Blob, *evsChainHashes, error) {
	store, budget := self.client.args.Store, result.objects.blobBudget()
	// the result so far: a checkpoint's or a diff's blob, or the writer chunks go into
	var current *Blob
	var chunks *BlobWriter
	var hashes *evsChainHashes
	fail := func(err error) (*Blob, *evsChainHashes, error) {
		if current != nil {
			current.Close()
		}
		if chunks != nil {
			chunks.Abort()
		}
		return nil, nil, err
	}
	var inlineKey *EvsObjectKey
	var previousRecordId Id
	diffCount := 0
	for index, locator := range entry.GetChain() {
		header, body, nextInlineKey, err := self.openRecord(ctx, result, push, entry, fileId, locator, index == 0, inlineKey)
		if err != nil {
			return fail(err)
		}
		inlineKey = nextInlineKey
		if onRecord != nil {
			onRecord(header, locator)
		}
		switch header.Kind {
		case protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT:
			if index != 0 {
				return fail(fmt.Errorf("%w: a checkpoint inside a chain", ErrEvsSealInvalid))
			}
			hashes = newEvsChainHashes(entry, fields)
			if current, err = writeBlob(store, budget, func(writer *BlobWriter) error {
				_, err := io.Copy(hashes.writer(writer), body)
				return err
			}); err != nil {
				return fail(err)
			}
		case protocol.EvsRecordKind_EVS_RECORD_DIFF:
			diffCount += 1
			if chunks != nil {
				// the chunks so far are the diff's base
				writer := chunks
				chunks = nil
				if current, err = writer.Blob(); err != nil {
					return fail(err)
				}
			}
			if current == nil || header.BaseRecordId != previousRecordId || EvsChainMaxRecordCount <= diffCount {
				return fail(fmt.Errorf("%w: a diff off its chain", ErrEvsSealInvalid))
			}
			nextHashes := newEvsChainHashes(entry, fields)
			next, err := evsApplyDiff(store, budget, current, body, nextHashes)
			if err != nil {
				return fail(err)
			}
			current.Close()
			current, hashes = next, nextHashes
		case protocol.EvsRecordKind_EVS_RECORD_CHUNK:
			if chunks == nil {
				if current == nil && index != 0 {
					return fail(fmt.Errorf("%w: a chunk after a checkpoint", ErrEvsSealInvalid))
				}
				chunks = NewBlobWriter(store, budget)
				if current == nil {
					hashes = newEvsChainHashes(entry, fields)
				} else {
					// a chunk on the result so far, which it extends: those bytes again, hashed already
					if _, err := io.Copy(chunks, current.Reader()); err != nil {
						return fail(err)
					}
					current.Close()
					current = nil
				}
			}
			if _, err := io.Copy(hashes.writer(chunks), body); err != nil {
				return fail(err)
			}
		}
		previousRecordId = header.RecordId
	}
	if chunks != nil {
		writer := chunks
		chunks = nil
		blob, err := writer.Blob()
		if err != nil {
			return fail(err)
		}
		current = blob
	}
	return current, hashes, nil
}

// A diff's delta, body, applied to base, into a blob in budget whose hashes are taken as it is written. Only the
// delta's own faults are tampering (ErrEvsSealInvalid): bytes no git delta holds, or a result past
// EvsFileMaxByteCount. The store failing to read the base or to write the result comes back as it is, since a local
// failure is an error, not a refusal; so does the body's own error, whose bad seal names itself (EvsRecordReader).
func evsApplyDiff(store SidecarStore, budget *BlobBudget, base *Blob, body io.Reader, hashes *evsChainHashes) (*Blob, error) {
	baseReader := base.Reader()
	defer baseReader.Close()
	next, err := writeBlob(store, budget, func(writer *BlobWriter) error {
		_, err := EvsGitDeltaApply(baseReader, body, EvsFileMaxByteCount, hashes.writer(writer), DefaultEvsGitDeltaSettings())
		return err
	})
	if errors.Is(err, ErrEvsGitDeltaInvalid) || errors.Is(err, ErrEvsGitDeltaTooLarge) {
		return nil, fmt.Errorf("%w: %w", ErrEvsSealInvalid, err)
	}
	return next, err
}

// One record of a chain, its header opened and its body's reader: inline, from its locator's bytes; in a segment,
// from the segment's key block and the record's range.
func (self *EvsRepo) openRecord(ctx context.Context, result *evsReadResult, push *protocol.EvsPush, entry *protocol.EvsEntryVersion, fileId Id, locator *protocol.EvsLocator, first bool, inlineKey *EvsObjectKey) (*EvsRecordHeader, io.Reader, *EvsObjectKey, error) {
	keys := result.keys
	switch protocol.EvsLocatorKind(locator.GetKind()) {
	case protocol.EvsLocatorKind_EVS_LOCATOR_INLINE:
		manifest, err := keys.manifest(ctx, push.GetGeneration())
		if err != nil {
			return nil, nil, nil, err
		}
		var fekKey *EvsFekKey
		if first || inlineKey == nil {
			fekKey, err = keys.fek(ctx, push.GetGeneration())
			if err != nil {
				return nil, nil, nil, err
			}
			inlineKey = nil
		}
		header, body, objectKey, err := EvsOpenInlineRecord(manifest, fekKey, inlineKey, fileId, locator.GetInline())
		if err != nil {
			return nil, nil, nil, err
		}
		return header, bytes.NewReader(body), objectKey, nil
	case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT, protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
		// format 2: a kind-5 locator names a kind-5 segment, and a kind-1 locator may name one too, adopted when
		// versioning turned on; either reads as kind 1 past its header (evs_segment_kind5.go)
		versionless := protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT
		if result.objects.missing[hex.EncodeToString(locator.GetId())] {
			return nil, nil, nil, ErrEvsObjectMissing
		}
		headerByteCount := uint32(evsSegmentKeyedHeaderByteCount)
		if versionless {
			headerByteCount = evsKind5KeyedRecordOffset
		}
		headerRange, ok := result.objects.segmentRange(locator.GetId(), 0, headerByteCount)
		if !ok {
			return nil, nil, nil, ErrEvsObjectMissing
		}
		recordRange, ok := result.objects.segmentRange(locator.GetId(), locator.GetOffset(), locator.GetLength())
		if !ok {
			return nil, nil, nil, ErrEvsObjectMissing
		}
		headerBytes, err := io.ReadAll(headerRange)
		if err != nil {
			return nil, nil, nil, err
		}
		var segmentHeader *EvsSegmentHeader
		wrappedKeyOffset := EvsSegmentHeaderByteCount
		if 4 < len(headerBytes) && headerBytes[4] == evsSegmentFormat2 {
			if self.client.format2Reader() == nil {
				return nil, nil, nil, fmt.Errorf("%w: a kind-5 segment", ErrEvsFormatUnsupported)
			}
			if len(headerBytes) < evsKind5KeyedRecordOffset {
				// a kind-1 locator's header range stops short of a kind-5 header's key block
				wholeRange, ok := result.objects.segmentRange(locator.GetId(), 0, evsKind5KeyedRecordOffset)
				if !ok {
					return nil, nil, nil, ErrEvsObjectMissing
				}
				if headerBytes, err = io.ReadAll(wholeRange); err != nil {
					return nil, nil, nil, err
				}
			}
			kind5Header, err := ParseEvsKind5SegmentHeader(headerBytes)
			if err != nil {
				return nil, nil, nil, err
			}
			segmentHeader = &kind5Header.EvsSegmentHeader
			wrappedKeyOffset = EvsKind5SegmentHeaderByteCount
		} else {
			if versionless {
				return nil, nil, nil, fmt.Errorf("%w: a versionless locator naming a format-1 segment", ErrEvsSealInvalid)
			}
			segmentHeader, err = ParseEvsSegmentHeader(headerBytes)
			if err != nil {
				return nil, nil, nil, err
			}
		}
		if segmentHeader.RepoId != self.repoId {
			return nil, nil, nil, fmt.Errorf("%w: a segment of another repo", ErrEvsSealInvalid)
		}
		manifest, err := keys.manifest(ctx, segmentHeader.Generation)
		if err != nil {
			return nil, nil, nil, err
		}
		sealedHeader := make([]byte, EvsRecordHeaderByteCount)
		if _, err := io.ReadFull(recordRange, sealedHeader); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: a record range cut short", ErrEvsSealInvalid)
		}
		header, err := EvsOpenRecordHeader(manifest, sealedHeader)
		if err != nil {
			return nil, nil, nil, err
		}
		if EvsRecordByteCount(header.BodyLength) != uint64(locator.GetLength()) {
			return nil, nil, nil, fmt.Errorf("%w: a record whose length is not its locator's", ErrEvsSealInvalid)
		}
		var objectKey *EvsObjectKey
		switch header.KeyRefKind {
		case protocol.EvsKeyRefKind_EVS_KEY_REF_CONTAINER:
			if header.Generation != segmentHeader.Generation {
				return nil, nil, nil, fmt.Errorf("%w: a container-keyed record of another generation", ErrEvsSealInvalid)
			}
			fekKey, err := keys.fek(ctx, segmentHeader.Generation)
			if err != nil {
				return nil, nil, nil, err
			}
			objectKey, err = EvsUnwrapObjectKey(fekKey, headerBytes[wrappedKeyOffset:wrappedKeyOffset+EvsWrappedKeyByteCount])
			if err != nil {
				return nil, nil, nil, err
			}
		default:
			objectKey, err = self.slotKey(ctx, result, header)
			if err != nil {
				return nil, nil, nil, err
			}
		}
		reader := NewEvsRecordReader()
		if err := reader.Begin(recordRange, header, objectKey, self.repoId, fileId); err != nil {
			return nil, nil, nil, err
		}
		return header, reader, inlineKey, nil
	default:
		return nil, nil, nil, fmt.Errorf("%w: locator kind %d", ErrEvsFormatUnsupported, locator.GetKind())
	}
}

// The key a slot-keyed record names, from its slot under fek of the key's generation; a deposit's, opened by the drop
// key before the read reconstructs it (evs_consume.go).
func (self *EvsRepo) slotKey(ctx context.Context, result *evsReadResult, header *EvsRecordHeader) (*EvsObjectKey, error) {
	if deposit := result.keys.deposit; deposit != nil && deposit.slotId == header.SlotId {
		if header.KeyIndex != 0 || header.Generation != deposit.generation {
			return nil, fmt.Errorf("%w: a deposit record naming another key", ErrEvsSealInvalid)
		}
		return deposit.objectKey, nil
	}
	slotBytes, ok := result.objects.slot(header.SlotId.Bytes())
	if !ok {
		return nil, ErrEvsObjectMissing
	}
	slot, err := EvsDecodeSlotObject(slotBytes)
	if err != nil {
		return nil, err
	}
	slotKey, ok := EvsSlotKeyAt(slot, uint32(header.KeyIndex))
	if !ok {
		// erased, or withheld: reconstructContent judges which
		return nil, &evsSlotKeyGoneError{slotId: header.SlotId, keyIndex: header.KeyIndex}
	}
	if slotKey.GetGeneration() != header.Generation {
		return nil, fmt.Errorf("%w: a slot holding the record's key index under another generation", ErrEvsSealInvalid)
	}
	fekKey, err := result.keys.fek(ctx, slotKey.GetGeneration())
	if err != nil {
		return nil, err
	}
	return EvsOpenSlotKey(fekKey, slotKey)
}

// A time_ms as a time.
func evsTime(timeMs int64) time.Time {
	return time.UnixMilli(timeMs).UTC()
}
