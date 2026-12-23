// One network's durable writes in one append-only file (DESIGN-COMPUTE §53.2; D-MANY-1), so writers that wait for the
// disk at the same time wait for one sync. A batch (state_batch.go) is some whole files of the network's stores,
// written or removed together. It goes through four steps:
//
//	append      sealed into the log, in order, by the caller, under no lock but the log's own
//	sync        one covers every batch appended before it began; only now is a batch told durable
//	write       the batch's files, from the log and themselves unsynced, in the log's order
//	checkpoint  the files are synced, then the part of the log that wrote them is removed
//
// A start replays what no checkpoint cut, before any store answers, so the files hold what they would after an
// orderly stop. A file is only written from a durable batch, so no file ever holds what the log may lose.
//
//	net/<network_id>/log/<number>   one segment, 20 digits; a checkpoint starts the next and removes the ones before
//
//	magic "URNL" | version 1 | root generation, uint64
//	record 0 | record 1 | ...
//	record:  length, uint32 | the length's complement, uint32 | index, uint64 | nonce, 24 B | ciphertext and tag
//	plain:   flags, uint8 | durable, uint64 | previous, uint64 | a batch's bytes, or a part of them
//
// Integers are big endian. A record's additional data is its network, its segment's number and its index. durable is
// how many of the segment's records a sync had covered when this one was written, and previous how many records the
// segment before this one ended with.
//
// A tail no sync covered may be damaged in any way: some media extend a file before they write it. So the log ends at
// the first record that does not open, unless a later record that does open says a sync had covered it: then a durable
// record is damaged, which is ErrSidecarStoreFailed and never the end of the log (D-CORE-15). Only the last segment
// may end in a tail, since a segment is synced whole before the next is made.
//
// A failed sync takes back every batch it was for: the log is cut to its last durable record before anything else is
// appended, and the epoch moves, so state built on those batches is read from the files again (SidecarStoreEpoch).
//
// A file the log still holds may only be changed through the log, or replaying it would bring the older one back. So a
// store's own synced write or removal of such a file checkpoints first (release), which is also how an erase leaves
// nothing behind: code that knows nothing of the log stays right.
//
// A rotation needs no re-sealing here: the log holds plain content under its own class's key, so a checkpoint, which
// every pass of a rotation makes, is enough to leave the old root.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

// The format's values.
const (
	networkLogName               = "log"
	networkLogClass              = "network-log"
	networkLogMagic              = "URNL"
	networkLogVersion            = 1
	networkLogHeaderByteCount    = 4 + 1 + 8
	networkLogFrameByteCount     = 4 + 4 + 8
	networkLogPrefixByteCount    = 1 + 8 + 8
	networkLogNonceByteCount     = chacha20poly1305.NonceSizeX
	networkLogSealedMinByteCount = networkLogNonceByteCount + networkLogPrefixByteCount + chacha20poly1305.Overhead
	networkLogNumberDigitCount   = 20
	networkLogPathMaxByteCount   = 4 * 1024
	networkLogRecordByteCount    = 1024 * 1024
	networkLogFlagLast           = 1
	networkLogOpPut              = 1
	networkLogOpRemove           = 2
	networkLogOpHeaderByteCount  = 1 + 2 + 1 + 4
)

var (
	// The segment's bytes are not a log's, or a durable record of it is damaged.
	errNetworkLogDamaged = fmt.Errorf("%w: a network log is damaged", ErrSidecarStoreFailed)
	// A backend that cannot keep a network log holds one, which only a wrong backend for the directory does.
	errNetworkLogBackend = fmt.Errorf("%w: this backend keeps no network log", ErrSidecarStoreFailed)
)

// One file of a batch, written whole or removed.
type networkLogOp struct {
	// the file's class, empty for a removal
	class string
	// inside net/<network_id>
	path     string
	content  []byte
	isRemove bool
}

// Where a batch stands.
type networkLogBatchState int

const (
	// in the log, not yet durable
	networkLogBatchAppended networkLogBatchState = iota
	networkLogBatchDurable
	// a failed sync took it back
	networkLogBatchDropped
)

// One batch in the log. Its fields are guarded by the log's stateLock, ops aside, which never change until the files
// are written.
type networkLogBatch struct {
	ops   []networkLogOp
	state networkLogBatchState
	err   error
}

// One open segment.
type networkLogSegment struct {
	number     uint64
	generation uint64
	file       SidecarStoreBackendAppendFile
	// how many records the segment before ended with
	previousRecordCount uint64

	// Under appendLock: what is written, and whether the file may hold more than byteCount.
	byteCount   int64
	recordCount uint64
	hasTail     bool

	// Under stateLock: what a sync covered, and whether the segment's own name is durable.
	durableByteCount   int64
	durableRecordCount uint64
	isNamed            bool
}

// What a segment on the disk holds, until a checkpoint removes it. Guarded by the log's stateLock.
type networkLogHeldSegment struct {
	// every path a batch of it writes or removes
	paths     map[string]bool
	byteCount int64
}

// One keychain's log. Four locks are taken in this order, each held across the I/O it orders: checkpointLock, one
// checkpoint at a time; syncLock, one sync at a time; appendLock, the order of the records; writeLock, the order of
// the files. stateLock is last, and never held across I/O. A caller may hold its own lock over any of them, and none
// of them is held over a caller's.
type networkLog struct {
	keychain *keychain

	checkpointLock sync.Mutex
	syncLock       sync.Mutex
	appendLock     sync.Mutex
	writeLock      sync.Mutex

	// files with a batch not yet written, so a read that finds none takes no lock
	unwrittenCount atomic.Int64
	// one checkpoint in the background at a time
	isCheckpointing atomic.Bool

	stateLock sync.Mutex
	isClosed  bool
	// the segment appends go to, nil until the first
	segment *networkLogSegment
	// the last segment's number and record count, for the next one's
	lastNumber      uint64
	lastRecordCount uint64
	// in log order: those no sync covers yet, then those whose files are not written yet
	appendedBatches []*networkLogBatch
	durableBatches  []*networkLogBatch
	// how many batches not yet written hold each path
	pathBatchCounts map[string]int
	// every segment on the disk by number, the open one among them
	heldSegments map[uint64]*networkLogHeldSegment
	// the size past which the next checkpoint starts in the background
	checkpointByteCount int64
}

// The log of keychain, which holds nothing until its replay or its first append.
func newNetworkLog(keychain *keychain) *networkLog {
	return &networkLog{
		keychain:            keychain,
		pathBatchCounts:     map[string]int{},
		heldSegments:        map[uint64]*networkLogHeldSegment{},
		checkpointByteCount: keychain.instance.settings.LogCheckpointByteCount,
	}
}

// Segment number's path in the network's directory.
func networkLogPath(number uint64) string {
	return fmt.Sprintf("%s/%0*d", networkLogName, networkLogNumberDigitCount, number)
}

// Whether path, in a network's directory, is the log's own.
func isNetworkLogPath(path string) bool {
	return strings.HasPrefix(path, networkLogName+"/")
}

// Whether name takes the log's directory, in any case, which is one directory on APFS and NTFS.
func takesNetworkLogName(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return strings.EqualFold(first, networkLogName)
}

// The backend's side of the log, or nil where it keeps none.
func (self *networkLog) backend() SidecarStoreLogBackend {
	backend, _ := self.keychain.instance.backend.(SidecarStoreLogBackend)
	return backend
}

// Segment number's path in the backend.
func (self *networkLog) backendPath(number uint64) string {
	return networkFilePath(self.keychain.networkId, networkLogPath(number))
}

// A segment's header.
func networkLogHeader(generation uint64) []byte {
	header := make([]byte, 0, networkLogHeaderByteCount)
	header = append(header, networkLogMagic...)
	header = append(header, networkLogVersion)
	return binary.BigEndian.AppendUint64(header, generation)
}

// A record's additional data.
func (self *networkLog) additionalData(number uint64, index uint64) []byte {
	additionalData := make([]byte, 0, len(networkLogMagic)+len(self.keychain.networkId)+8+8)
	additionalData = append(additionalData, networkLogMagic...)
	additionalData = append(additionalData, self.keychain.networkId[:]...)
	additionalData = binary.BigEndian.AppendUint64(additionalData, number)
	return binary.BigEndian.AppendUint64(additionalData, index)
}

// A batch's bytes.
func encodeNetworkLogOps(ops []networkLogOp) ([]byte, error) {
	byteCount := 4
	for _, op := range ops {
		if op.path == "" || networkLogPathMaxByteCount < len(op.path) || uint64(^uint32(0)) < uint64(len(op.content)) {
			return nil, ErrSidecarStoreName
		}
		byteCount += networkLogOpHeaderByteCount + len(op.path) + len(op.class) + len(op.content)
	}
	encoded := make([]byte, 0, byteCount)
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(ops)))
	for _, op := range ops {
		kind := byte(networkLogOpPut)
		if op.isRemove {
			kind = networkLogOpRemove
		}
		encoded = append(encoded, kind)
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(op.path)))
		encoded = append(encoded, op.path...)
		if op.isRemove {
			continue
		}
		encoded = append(encoded, byte(len(op.class)))
		encoded = append(encoded, op.class...)
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(op.content)))
		encoded = append(encoded, op.content...)
	}
	return encoded, nil
}

// The files of a batch's bytes, which hold no part of encoded.
func decodeNetworkLogOps(encoded []byte) ([]networkLogOp, error) {
	cursor := &wrapCursor{remaining: encoded}
	count := cursor.takeUint32()
	ops := []networkLogOp{}
	for i := uint32(0); i < count && !cursor.failed; i += 1 {
		kind := cursor.takeUint8()
		op := networkLogOp{path: string(cursor.take(int(cursor.takeUint16()))), isRemove: kind == networkLogOpRemove}
		switch kind {
		case networkLogOpPut:
			op.class = string(cursor.take(int(cursor.takeUint8())))
			contentByteCount := cursor.takeUint32()
			if uint64(len(cursor.remaining)) < uint64(contentByteCount) {
				return nil, errNetworkLogDamaged
			}
			op.content = bytes.Clone(cursor.take(int(contentByteCount)))
			if !isSealClass(op.class) {
				return nil, errNetworkLogDamaged
			}
		case networkLogOpRemove:
		default:
			return nil, errNetworkLogDamaged
		}
		if op.path == "" || takesNetworkLogName(op.path) {
			return nil, errNetworkLogDamaged
		}
		ops = append(ops, op)
	}
	if !cursor.finished() {
		return nil, errNetworkLogDamaged
	}
	return ops, nil
}

// Appends ops as one batch, refusing one begun before the epoch moved. The batch is in the log's order from here and
// durable once wait says so.
func (self *networkLog) append(ops []networkLogOp, epoch uint64) (*networkLogBatch, error) {
	encoded, err := encodeNetworkLogOps(ops)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	self.appendLock.Lock()
	defer self.appendLock.Unlock()
	if self.closed() {
		return nil, ErrSidecarStoreLocked
	}
	if self.keychain.instance.storeEpoch.Load() != epoch {
		return nil, ErrSidecarStoreBatchStale
	}
	segment, err := self.segmentWithLock()
	if err != nil {
		return nil, err
	}
	if segment.hasTail {
		if err := segment.file.Truncate(segment.byteCount); err != nil {
			return nil, err
		}
		segment.hasTail = false
	}
	out, recordCount, err := self.sealWithLock(segment, encoded)
	if err != nil {
		return nil, err
	}
	if _, err := segment.file.Write(out); err != nil {
		// a part of it may be there, or all: the next append or checkpoint cuts it off, and until then a restart may
		// find it whole
		segment.hasTail = true
		return nil, fmt.Errorf("%w: %w", ErrSidecarStoreUncertain, storeFault(err))
	}
	segment.byteCount += int64(len(out))
	segment.recordCount += recordCount

	batch := &networkLogBatch{ops: ops}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.appendedBatches = append(self.appendedBatches, batch)
	held := self.heldSegments[segment.number]
	held.byteCount = segment.byteCount
	for _, op := range ops {
		self.pathBatchCounts[op.path] += 1
		self.unwrittenCount.Add(1)
		held.paths[op.path] = true
	}
	return batch, nil
}

// Whether the log takes no more.
func (self *networkLog) closed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isClosed
}

// The segment to append to, made when there is none.
func (self *networkLog) segmentWithLock() (*networkLogSegment, error) {
	segment, number, previousRecordCount := func() (*networkLogSegment, uint64, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.segment, self.lastNumber + 1, self.lastRecordCount
	}()
	if segment != nil && segment.file != nil {
		return segment, nil
	}
	if segment != nil {
		// the last segment of a replay, which goes on
		file, _, err := self.keychain.instance.backend.OpenAppend(self.backendPath(segment.number))
		if err != nil {
			return nil, err
		}
		segment.file = file
		return segment, nil
	}
	generation, err := self.keychain.holdGeneration(0)
	if err != nil {
		return nil, err
	}
	file, _, err := self.keychain.instance.backend.OpenAppend(self.backendPath(number))
	if err != nil {
		self.keychain.releaseGeneration(generation)
		return nil, err
	}
	segment = &networkLogSegment{
		number:              number,
		generation:          generation,
		file:                file,
		previousRecordCount: previousRecordCount,
		// a file a failed first append left goes first
		hasTail: true,
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.segment = segment
	self.lastNumber = number
	self.heldSegments[number] = &networkLogHeldSegment{paths: map[string]bool{}}
	return segment, nil
}

// Seals a batch's bytes as the segment's next records, its header before the first.
func (self *networkLog) sealWithLock(segment *networkLogSegment, encoded []byte) ([]byte, uint64, error) {
	aead, err := self.keychain.classAead(networkLogClass, segment.generation)
	if err != nil {
		return nil, 0, err
	}
	durable := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return segment.durableRecordCount
	}()
	recordCount := (len(encoded) + networkLogRecordByteCount - 1) / networkLogRecordByteCount
	out := make([]byte, 0, networkLogHeaderByteCount+recordCount*(networkLogFrameByteCount+networkLogSealedMinByteCount)+len(encoded))
	if segment.byteCount == 0 {
		out = append(out, networkLogHeader(segment.generation)...)
	}
	plain := make([]byte, 0, networkLogPrefixByteCount+min(len(encoded), networkLogRecordByteCount))
	defer func() { clear(plain[:cap(plain)]) }()
	for i := 0; i < recordCount; i += 1 {
		part := encoded[i*networkLogRecordByteCount : min((i+1)*networkLogRecordByteCount, len(encoded))]
		flags := byte(0)
		if i == recordCount-1 {
			flags = networkLogFlagLast
		}
		plain = append(plain[:0], flags)
		plain = binary.BigEndian.AppendUint64(plain, durable)
		plain = binary.BigEndian.AppendUint64(plain, segment.previousRecordCount)
		plain = append(plain, part...)

		index := segment.recordCount + uint64(i)
		sealedByteCount := uint32(networkLogNonceByteCount + len(plain) + aead.Overhead())
		out = binary.BigEndian.AppendUint32(out, sealedByteCount)
		out = binary.BigEndian.AppendUint32(out, ^sealedByteCount)
		out = binary.BigEndian.AppendUint64(out, index)
		nonce := make([]byte, networkLogNonceByteCount)
		if _, err := io.ReadFull(self.keychain.instance.random, nonce); err != nil {
			return nil, 0, storeFault(err)
		}
		out = append(out, nonce...)
		out = aead.Seal(out, nonce, plain, self.additionalData(segment.number, index))
	}
	return out, uint64(recordCount), nil
}

// Returns once batch is durable, by a sync it may share, or with why it is not in force. An error that is
// ErrSidecarStoreUncertain may still be there after a restart.
func (self *networkLog) wait(batch *networkLogBatch) error {
	settled := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return batch.state != networkLogBatchAppended, batch.err
	}
	if ok, err := settled(); ok {
		return err
	}
	testHookBarrier("state.log.sync.before", self.keychain.hookKey)
	func() {
		self.syncLock.Lock()
		defer self.syncLock.Unlock()
		// the sync just waited out may have covered it
		if ok, _ := settled(); !ok {
			self.syncWithLock()
		}
	}()
	testHookBarrier("state.log.sync.after", self.keychain.hookKey)
	// durable, so a file that will not write now is written later, or by the next start
	if err := self.writeFiles(false); err != nil {
		self.keychain.instance.log.Warningf("[state]a network log's files were not written: %s", err)
	}
	self.checkpointIfDue()
	_, err := settled()
	return err
}

// Makes every batch appended so far durable. The caller holds syncLock and not appendLock, so appends go on.
func (self *networkLog) syncWithLock() error {
	var segment *networkLogSegment
	var count int
	var byteCount int64
	var recordCount uint64
	func() {
		self.appendLock.Lock()
		defer self.appendLock.Unlock()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		segment, count = self.segment, len(self.appendedBatches)
		if count != 0 {
			byteCount, recordCount = segment.byteCount, segment.recordCount
		}
	}()
	if count == 0 {
		return nil
	}
	return self.syncSegmentWithLock(segment, count, byteCount, recordCount, false)
}

// Syncs segment and takes its first count batches, which end at byteCount, as durable, or takes back every batch no
// sync covers. holdsAppend says the caller holds appendLock.
func (self *networkLog) syncSegmentWithLock(segment *networkLogSegment, count int, byteCount int64, recordCount uint64,
	holdsAppend bool) error {
	err := segment.file.Sync()
	if err == nil && !segment.isNamed {
		err = self.keychain.instance.backend.SyncDirectory(self.backendPath(segment.number))
	}
	if err != nil {
		err = storeFault(err)
		if !holdsAppend {
			self.appendLock.Lock()
			defer self.appendLock.Unlock()
		}
		return self.dropWithLock(segment, err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	segment.isNamed = true
	segment.durableByteCount = byteCount
	segment.durableRecordCount = recordCount
	for _, batch := range self.appendedBatches[:count] {
		batch.state = networkLogBatchDurable
	}
	self.durableBatches = append(self.durableBatches, self.appendedBatches[:count]...)
	self.appendedBatches = slices.Clone(self.appendedBatches[count:])
	return nil
}

// Takes back every batch no sync covers, after one failed: the epoch moves with nothing able to append between, and
// the segment is cut to what is durable. Cut durably, the batches are gone for good; otherwise a restart may find
// them, and the next append cuts before it writes. The caller holds syncLock and appendLock.
func (self *networkLog) dropWithLock(segment *networkLogSegment, cause error) error {
	segment.hasTail = true
	durableByteCount, durableRecordCount := func() (int64, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return segment.durableByteCount, segment.durableRecordCount
	}()
	err := cause
	if cutErr := segment.file.Truncate(durableByteCount); cutErr == nil && segment.file.Sync() == nil {
		segment.hasTail = false
	} else {
		err = fmt.Errorf("%w: %w", ErrSidecarStoreUncertain, cause)
	}
	segment.byteCount, segment.recordCount = durableByteCount, durableRecordCount

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keychain.instance.storeEpoch.Add(1)
	self.heldSegments[segment.number].byteCount = durableByteCount
	for _, batch := range self.appendedBatches {
		batch.state, batch.err = networkLogBatchDropped, err
		self.writtenWithLock(batch)
	}
	self.appendedBatches = nil
	return err
}

// Counts batch's files as no longer to be written, and clears what they held.
func (self *networkLog) writtenWithLock(batch *networkLogBatch) {
	for _, op := range batch.ops {
		clear(op.content)
		self.pathBatchCounts[op.path] -= 1
		if self.pathBatchCounts[op.path] == 0 {
			delete(self.pathBatchCounts, op.path)
		}
		self.unwrittenCount.Add(-1)
	}
	batch.ops = nil
}

// Writes the files of every durable batch, in the log's order. Unless mustWait, a write under way in another call is
// left to it: that call looks again once it is done.
func (self *networkLog) writeFiles(mustWait bool) error {
	remaining := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return len(self.durableBatches) != 0
	}
	for remaining() {
		if mustWait {
			self.writeLock.Lock()
		} else if !self.writeLock.TryLock() {
			return nil
		}
		err := func() error {
			defer self.writeLock.Unlock()
			return self.writeFilesWithLock()
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// Writes what the durable batches leave at each path: a file a later batch of these replaces or removes is not
// written first. All of them stay to be written after an error, which writing them again undoes.
func (self *networkLog) writeFilesWithLock() error {
	batches := func() []*networkLogBatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.durableBatches)
	}()
	pathOps := map[string]networkLogOp{}
	paths := []string{}
	for _, batch := range batches {
		for _, op := range batch.ops {
			if _, ok := pathOps[op.path]; !ok {
				paths = append(paths, op.path)
			}
			pathOps[op.path] = op
		}
	}
	for _, path := range paths {
		if err := self.writeFile(pathOps[path]); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, batch := range batches {
		self.writtenWithLock(batch)
	}
	self.durableBatches = slices.Clone(self.durableBatches[len(batches):])
	return nil
}

// Writes or removes one file, sealed as any file of its class, with no sync.
func (self *networkLog) writeFile(op networkLogOp) error {
	keychain := self.keychain
	backendPath := networkFilePath(keychain.networkId, op.path)
	if op.isRemove {
		keychain.commitLock.RLock()
		defer keychain.commitLock.RUnlock()
		return keychain.instance.backend.Remove(backendPath)
	}
	generation, err := keychain.holdGeneration(0)
	if err != nil {
		return err
	}
	defer keychain.releaseGeneration(generation)
	header := &sealHeader{generation: generation, class: op.class}
	if _, err := io.ReadFull(keychain.instance.random, header.noncePrefix[:]); err != nil {
		return storeFault(err)
	}
	sealed := &bytes.Buffer{}
	seal, err := newSealWriter(sealed, header, op.path, func() (cipher.AEAD, error) {
		return keychain.classAead(op.class, generation)
	})
	if err != nil {
		return storeFault(err)
	}
	if _, err := seal.Write(op.content); err != nil {
		seal.abandon()
		return err
	}
	if err := seal.finish(); err != nil {
		return err
	}
	keychain.commitLock.RLock()
	defer keychain.commitLock.RUnlock()
	if err := self.backend().WriteUnsynced(backendPath, sealed.Bytes()); err != nil {
		return err
	}
	keychain.noteStaleCommit(generation)
	return nil
}

// A file of a network, or every file whose path starts with a prefix.
type networkLogScope struct {
	path     string
	isPrefix bool
}

// Whether paths, by path, holds one of the scope's.
func networkLogScopeHolds[V any](scope networkLogScope, paths map[string]V) bool {
	if !scope.isPrefix {
		_, ok := paths[scope.path]
		return ok
	}
	for path := range paths {
		if strings.HasPrefix(path, scope.path) {
			return true
		}
	}
	return false
}

// Writes the scope's files of every batch appended so far, so a read of a store sees what was appended before it. A
// batch whose sync fails is not in force, and its own waiter hears of it.
func (self *networkLog) settle(scope networkLogScope) error {
	if self.unwrittenCount.Load() == 0 {
		return nil
	}
	isUnwritten := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return networkLogScopeHolds(scope, self.pathBatchCounts)
	}
	if !isUnwritten() {
		return nil
	}
	func() {
		self.syncLock.Lock()
		defer self.syncLock.Unlock()
		self.syncWithLock()
	}()
	return self.writeFiles(true)
}

// Readies the scope for a write or removal the log takes no part in: where the log holds a file of it, the files are
// synced and the log cut first, so no replay brings an older one back.
func (self *networkLog) release(scope networkLogScope) error {
	isHeld := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, held := range self.heldSegments {
			if networkLogScopeHolds(scope, held.paths) {
				return true
			}
		}
		return false
	}
	if !isHeld() {
		return nil
	}
	return self.checkpoint()
}

// The bytes of every segment on the disk. The caller holds stateLock.
func (self *networkLog) byteCountWithLock() int64 {
	byteCount := int64(0)
	for _, held := range self.heldSegments {
		byteCount += held.byteCount
	}
	return byteCount
}

// Starts a checkpoint in the background once the log is long enough.
func (self *networkLog) checkpointIfDue() {
	isDue := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return !self.isClosed && self.checkpointByteCount <= self.byteCountWithLock()
	}
	if !isDue() || !self.isCheckpointing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer self.isCheckpointing.Store(false)
		if err := self.checkpoint(); err != nil {
			self.keychain.instance.log.Warningf("[state]a network log was not cut: %s", err)
			// tried again once the log has grown as much again
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.checkpointByteCount = self.byteCountWithLock() + self.keychain.instance.settings.LogCheckpointByteCount
		}
	}()
}

// Syncs every file the log holds and removes the segments that hold them. Appends go on meanwhile, in a new segment.
func (self *networkLog) checkpoint() error {
	self.checkpointLock.Lock()
	defer self.checkpointLock.Unlock()
	if self.closed() {
		return ErrSidecarStoreLocked
	}
	if err := self.endSegment(); err != nil {
		return err
	}
	if err := self.writeFiles(true); err != nil {
		return err
	}
	return self.cutWithLock()
}

// Syncs the files of every segment but the open one, and removes those segments. The caller holds checkpointLock, and
// the files are written.
func (self *networkLog) cutWithLock() error {
	numbers, paths := func() ([]uint64, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		numbers := []uint64{}
		paths := map[string]bool{}
		for number, held := range self.heldSegments {
			if self.segment != nil && number == self.segment.number {
				continue
			}
			numbers = append(numbers, number)
			maps.Copy(paths, held.paths)
		}
		slices.Sort(numbers)
		return numbers, slices.Sorted(maps.Keys(paths))
	}()
	if len(numbers) == 0 {
		return nil
	}
	backend := self.keychain.instance.backend
	backendPaths := make([]string, 0, len(paths))
	for _, path := range paths {
		backendPaths = append(backendPaths, networkFilePath(self.keychain.networkId, path))
	}
	if err := self.backend().SyncFiles(backendPaths); err != nil {
		return err
	}
	// oldest first, each removal durable before the next, so what a power cut leaves is always the log's end
	for _, number := range numbers {
		if err := backend.Remove(self.backendPath(number)); err != nil {
			return err
		}
		if err := backend.SyncDirectory(self.backendPath(number)); err != nil {
			return err
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.heldSegments, number)
		}()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.checkpointByteCount = self.keychain.instance.settings.LogCheckpointByteCount
	return nil
}

// Makes the open segment whole and durable, and leaves the next append to start another. What is appended so far is
// synced with appends going on, so the sync that holds them back covers only what came during that one. It must hold
// them: a segment made before the last one is whole would leave a start no way to tell a tail from damage.
func (self *networkLog) endSegment() error {
	self.syncLock.Lock()
	defer self.syncLock.Unlock()
	if err := self.syncWithLock(); err != nil {
		return err
	}
	self.appendLock.Lock()
	defer self.appendLock.Unlock()
	return self.endSegmentWithLock()
}

// endSegment under both locks.
func (self *networkLog) endSegmentWithLock() error {
	segment, count := func() (*networkLogSegment, int) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.segment, len(self.appendedBatches)
	}()
	if segment == nil {
		return nil
	}
	if count != 0 {
		if err := self.syncSegmentWithLock(segment, count, segment.byteCount, segment.recordCount, true); err != nil {
			return err
		}
	}
	if segment.hasTail && segment.file != nil {
		// nothing may follow a segment that ends in a tail
		if err := segment.file.Truncate(segment.byteCount); err != nil {
			return err
		}
		if err := segment.file.Sync(); err != nil {
			return storeFault(err)
		}
		segment.hasTail = false
	}
	if segment.file != nil {
		segment.file.Close()
	}
	self.keychain.releaseGeneration(segment.generation)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastRecordCount = segment.recordCount
	self.segment = nil
	return nil
}

// Ends the log with its keychain: every batch appended is synced or taken back, and written where it can be. What no
// checkpoint cut stays for the next replay.
func (self *networkLog) close() {
	self.checkpointLock.Lock()
	defer self.checkpointLock.Unlock()
	if err := self.closeWithLock(); err != nil {
		self.keychain.instance.log.Warningf("[state]a network log's files were not written: %s", err)
	}
}

// close, then cuts the whole log: with nothing able to append between, an orderly end leaves no segment. What cannot be
// cut stays as after close.
func (self *networkLog) end() {
	self.checkpointLock.Lock()
	defer self.checkpointLock.Unlock()
	err := self.closeWithLock()
	if err == nil {
		err = self.cutWithLock()
	}
	if err != nil {
		self.keychain.instance.log.Warningf("[state]a network log was not cut at its end: %s", err)
	}
}

// Takes no more appends and writes what is durable.
func (self *networkLog) closeWithLock() error {
	func() {
		self.syncLock.Lock()
		defer self.syncLock.Unlock()
		self.appendLock.Lock()
		defer self.appendLock.Unlock()
		if err := self.endSegmentWithLock(); err != nil {
			self.keychain.instance.log.Warningf("[state]a network log was not ended: %s", err)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.segment != nil && self.segment.file != nil {
			self.segment.file.Close()
		}
		self.segment = nil
		self.isClosed = true
	}()
	return self.writeFiles(true)
}

// A segment as read back.
type networkLogSegmentContent struct {
	generation uint64
	// through the last whole batch
	byteCount           int64
	recordCount         uint64
	previousRecordCount uint64
	opGroups            [][]networkLogOp
	// whether the file goes on past byteCount
	hasTail bool
}

// Brings the network's files up to its log, before any store answers. The files are written with no sync and the
// segments stay until a checkpoint, so a start cut short is made again whole. What cannot be read whole opens nothing.
func (self *networkLog) replay() error {
	instance := self.keychain.instance
	prefix := networkFilePath(self.keychain.networkId, networkLogName+"/")
	entries, err := instance.backend.List(prefix)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	if self.backend() == nil {
		return errNetworkLogBackend
	}
	numbers := []uint64{}
	for _, entry := range entries {
		text := strings.TrimPrefix(entry.Name, prefix)
		number, err := strconv.ParseUint(text, 10, 64)
		if err != nil || number == 0 || len(text) != networkLogNumberDigitCount {
			return errNetworkLogDamaged
		}
		numbers = append(numbers, number)
	}
	slices.Sort(numbers)

	pathOps := map[string]networkLogOp{}
	var last *networkLogSegmentContent
	for i, number := range numbers {
		if i != 0 && number != numbers[i-1]+1 {
			return errNetworkLogDamaged
		}
		encoded, err := func() ([]byte, error) {
			in, err := instance.backend.Open(self.backendPath(number))
			if err != nil {
				return nil, err
			}
			defer in.Close()
			encoded, err := io.ReadAll(in)
			if err != nil {
				return nil, storeFault(err)
			}
			return encoded, nil
		}()
		if err != nil {
			return err
		}
		content, err := self.readSegment(number, encoded)
		if err != nil {
			return err
		}
		if last != nil && (last.hasTail || content.recordCount != 0 && content.previousRecordCount != last.recordCount) {
			// a segment is whole before the next is made
			return errNetworkLogDamaged
		}
		paths := map[string]bool{}
		for _, ops := range content.opGroups {
			for _, op := range ops {
				pathOps[op.path] = op
				paths[op.path] = true
			}
		}
		self.heldSegments[number] = &networkLogHeldSegment{paths: paths, byteCount: content.byteCount}
		last = content
	}
	number := numbers[len(numbers)-1]
	if last.hasTail {
		if err := self.cutTail(number, last.byteCount); err != nil {
			return err
		}
	}
	for _, path := range slices.Sorted(maps.Keys(pathOps)) {
		if err := self.writeFile(pathOps[path]); err != nil {
			return err
		}
	}

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastNumber = number
	self.lastRecordCount = last.recordCount
	if last.recordCount == 0 {
		// its header may be another root's or cut short: the next append starts another, the cut makes this one whole
		return nil
	}
	generation, err := self.keychain.holdGeneration(last.generation)
	if err != nil {
		return err
	}
	self.segment = &networkLogSegment{
		number:              number,
		generation:          generation,
		previousRecordCount: last.previousRecordCount,
		byteCount:           last.byteCount,
		recordCount:         last.recordCount,
		durableByteCount:    last.byteCount,
		durableRecordCount:  last.recordCount,
	}
	return nil
}

// Cuts what a power cut left past a segment's last whole batch, durably.
func (self *networkLog) cutTail(number uint64, byteCount int64) error {
	file, _, err := self.keychain.instance.backend.OpenAppend(self.backendPath(number))
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Truncate(byteCount); err != nil {
		return err
	}
	return file.Sync()
}

// Reads segment number whole, up to its torn tail where it has one.
func (self *networkLog) readSegment(number uint64, encoded []byte) (*networkLogSegmentContent, error) {
	content := &networkLogSegmentContent{}
	reader := &networkLogReader{log: self, number: number, encoded: encoded}
	defer reader.release()
	if len(encoded) < networkLogHeaderByteCount || string(encoded[:4]) != networkLogMagic || encoded[4] != networkLogVersion {
		if reader.holdsDurable(0, 0) {
			return nil, errNetworkLogDamaged
		}
		content.hasTail = len(encoded) != 0
		return content, nil
	}
	content.generation = binary.BigEndian.Uint64(encoded[5:networkLogHeaderByteCount])
	offset, index := networkLogHeaderByteCount, uint64(0)
	content.byteCount = int64(offset)
	batch := []byte{}
	defer func() { clear(batch) }()
	for offset < len(encoded) {
		record, ok := reader.record(offset, content.generation)
		if !ok || record.index != index {
			break
		}
		batch = append(batch, record.part...)
		content.previousRecordCount = record.previousRecordCount
		offset += record.byteCount
		index += 1
		clear(record.part)
		if !record.isLast {
			continue
		}
		ops, err := decodeNetworkLogOps(batch)
		if err != nil {
			return nil, err
		}
		clear(batch)
		batch = batch[:0]
		content.opGroups = append(content.opGroups, ops)
		content.byteCount, content.recordCount = int64(offset), index
	}
	content.hasTail = content.byteCount != int64(len(encoded))
	if content.hasTail && reader.holdsDurable(int(content.byteCount), content.recordCount) {
		return nil, errNetworkLogDamaged
	}
	return content, nil
}

// Opens a segment's records, with the root its header names or, past damage, any the keychain holds.
type networkLogReader struct {
	log             *networkLog
	number          uint64
	encoded         []byte
	generationAeads map[uint64]cipher.AEAD
	releases        []func()
}

// One opened record.
type networkLogRecord struct {
	index               uint64
	isLast              bool
	durableRecordCount  uint64
	previousRecordCount uint64
	part                []byte
	byteCount           int
}

// The AEAD of a root, nil where the keychain holds no such root.
func (self *networkLogReader) aead(generation uint64) cipher.AEAD {
	if aead, ok := self.generationAeads[generation]; ok {
		return aead
	}
	aead, release, err := self.log.keychain.holdLogAead(networkLogClass)(generation)
	if err != nil {
		return nil
	}
	if self.generationAeads == nil {
		self.generationAeads = map[uint64]cipher.AEAD{}
	}
	self.generationAeads[generation] = aead
	self.releases = append(self.releases, release)
	return aead
}

// Gives the roots back.
func (self *networkLogReader) release() {
	for _, release := range self.releases {
		release()
	}
}

// The record at offset, false for bytes that hold no whole record of this segment.
func (self *networkLogReader) record(offset int, generation uint64) (*networkLogRecord, bool) {
	remaining := self.encoded[offset:]
	if len(remaining) < networkLogFrameByteCount+networkLogSealedMinByteCount {
		return nil, false
	}
	sealedByteCount := binary.BigEndian.Uint32(remaining[0:4])
	if ^sealedByteCount != binary.BigEndian.Uint32(remaining[4:8]) || sealedByteCount < networkLogSealedMinByteCount ||
		networkLogSealedMinByteCount+networkLogRecordByteCount < sealedByteCount ||
		len(remaining)-networkLogFrameByteCount < int(sealedByteCount) {
		return nil, false
	}
	aead := self.aead(generation)
	if aead == nil {
		return nil, false
	}
	index := binary.BigEndian.Uint64(remaining[8:networkLogFrameByteCount])
	sealed := remaining[networkLogFrameByteCount : networkLogFrameByteCount+int(sealedByteCount)]
	plain, err := aead.Open(nil, sealed[:networkLogNonceByteCount], sealed[networkLogNonceByteCount:],
		self.log.additionalData(self.number, index))
	if err != nil {
		return nil, false
	}
	return &networkLogRecord{
		index:               index,
		isLast:              plain[0]&networkLogFlagLast != 0,
		durableRecordCount:  binary.BigEndian.Uint64(plain[1:9]),
		previousRecordCount: binary.BigEndian.Uint64(plain[9:networkLogPrefixByteCount]),
		part:                plain[networkLogPrefixByteCount:],
		byteCount:           networkLogFrameByteCount + int(sealedByteCount),
	}, true
}

// Whether any record past offset says a sync covered more than recordCount records, so what does not open there is
// durable and damaged, and not a tail.
func (self *networkLogReader) holdsDurable(offset int, recordCount uint64) bool {
	generations := self.log.keychain.heldGenerations()
	for offset < len(self.encoded) {
		step := 1
		for _, generation := range generations {
			record, ok := self.record(offset, generation)
			if !ok {
				continue
			}
			clear(record.part)
			if recordCount < record.durableRecordCount {
				return true
			}
			step = record.byteCount
			break
		}
		offset += step
	}
	return false
}

// Drops the segments of a log no root here can open: those an earlier enrollment's removal left (createKeychain).
func (self *networkLog) removeSegments() error {
	backend := self.keychain.instance.backend
	entries, err := backend.List(networkFilePath(self.keychain.networkId, networkLogName+"/"))
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a SidecarStoreEntry, b SidecarStoreEntry) int { return cmp.Compare(a.Name, b.Name) })
	for _, entry := range entries {
		if err := errors.Join(backend.Remove(entry.Name), backend.SyncDirectory(entry.Name)); err != nil {
			return err
		}
	}
	return nil
}
