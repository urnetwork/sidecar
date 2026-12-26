// RECORD.md section 5.3's chain and journal for this sidecar's own entries, on every leg. Per (log_id,
// writer_sidecar_id) seq runs from 1 with no gap, and each prev_sha256 is the leaf of the entry before, 32 zero bytes
// at seq 1. One fsynced journal record holds each signed entry with its head {seq, leaf} before the entry can leave
// the daemon, so the two move together, and the head file is only a compaction of the journal:
//
//	<log_id>                  the head {seq, leaf}, kept once the journal records holding it are acknowledged
//	journal/<log_id>/<seq>    one signed entry, its key and salt, and its head, until its push commits
//	journal-body/<log_id>/<seq>
//	                          a body-apart entry's sealed body past 1 MiB, which its journal record names by size and
//	                          SHA-256 in place of holding it: written before the record, removed once what sends it is
//	                          settled after the record goes (removeBodies), and one no record names, a kill's leftover,
//	                          when the log next loads (owner decision 815)
//
// in the record component's sealed directory, <state>/net/<network_id>/record/ (§5.9). Ids are 32 lowercase hex
// characters and seq 20 decimal digits, so a listing sorts by seq. A crash before a record commits leaves nothing any
// reader saw, and the next entry takes that seq again; a crash after it leaves an entry that goes out with exactly
// its journaled bytes; so a writer's crash burns no seq, reuses none and raises no alarm. A file that does not decode
// is an error, never a fresh chain, since a fresh chain would sign seqs readers already pinned (I-16).
//
// An append goes in two steps (DESIGN-COMPUTE §53.2). Under the log's lock the entry takes its seq, is signed and goes
// into the network's log after every entry before it; the lock is let go, and the caller waits for the sync that makes
// it durable, which other writers share (state_batch.go). So the head in memory may name an entry that is not durable
// yet. Nothing sends one: the writer's queue holds it back until its wait answers (record_batch.go). If the sync fails
// the entry is gone, the store's epoch moves, and the chain is read from its files again before its next step, so the
// next entry takes that seq, as after a crash. A store that keeps no log writes the record durably inside the append.
//
// The two steps are the linearization point, record.chain.fsync, with .before ahead of the append and .after behind
// the wait, keyed by the log. A schedule holding one append at .before stalls only that log's next append and adoption:
// Head, Pending and Acknowledge go on, and different logs' appends run side by side. Writes of a head file pass
// record.chain.head the same way.
//
// One chain store owns its directory: two on one directory would hand out the same seqs, so the record component makes
// one, and §5.8's lock keeps one process to an instance.
//
// On a restart the writer replays Pending, re-sending each entry whose push outcome it does not know, and a direct
// writer then takes the higher of its head here and its stream's newest entry of this chain (AdoptStream). A
// depositor reads no log, so a device restored from an old backup forks its chain, and readers alarm on the fork
// (RECORD.md section 5.3's restart row).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The chain files' format values. The byte bound is far above any real file, a blob's 8 MiB body in base64 among
// them, so it only stops a decoder from reading a garbage file whole.
const (
	recordChainFileVersion     = 1
	recordJournalDirectory     = "journal"
	recordJournalBodyDirectory = "journal-body"
	recordChainSeqDigitCount   = 20
	recordChainMaxByteCount    = 32 * 1024 * 1024
)

var (
	// A chain file that does not decode, or holds a chain no writer could have made: never read as a fresh chain.
	ErrRecordChainCorrupt = errors.New("record chain corrupt")
	// A head another copy of this writer signed at a seq this chain also holds, with another leaf: a fork, which
	// readers alarm on (RECORD.md section 5.5's chain step). The head here stands.
	ErrRecordChainForked = errors.New("record chain forked")
)

// A writer's chain head in one log: its newest seq and that entry's leaf. Seq 0 is a chain with no entry, whose next
// entry is seq 1 with prev_sha256 32 zero bytes, which the zero Leaf is.
type RecordChainHead struct {
	Seq  uint64
	Leaf [sha256.Size]byte
}

// The record component's chains, one a log, for one writer: this sidecar. The only one on its directory.
type RecordChainStore struct {
	store           SidecarStore
	writerSidecarId Id

	stateLock sync.Mutex
	logChains map[Id]*recordChain
}

// One log's chain, under four locks taken in this order. appendLock serializes appends and adoptions, from an append's
// take until the network's log holds it, so a barrier held there stalls only what must follow it. loadLock serializes
// loads. headLock serializes writes of the head file, so it only rises, and keeps a load from reading an
// acknowledgment half made. Each is held across the store's I/O and never while waiting on anything else, and nothing
// loads while it holds headLock. stateLock guards the fields below it, never across I/O or a barrier.
type recordChain struct {
	logId   Id
	hookKey string

	appendLock sync.Mutex
	loadLock   sync.Mutex
	headLock   sync.Mutex

	stateLock sync.Mutex
	loaded    bool
	// the store's epoch at the load: once it moves, the fields below may name entries a failed sync took back
	epoch uint64
	head  RecordChainHead
	// the head file's own seq, which a compaction or an adoption raises
	headFileSeq uint64
	// journal records not yet acknowledged: seq to leaf
	pendingSeqLeafs map[uint64][sha256.Size]byte
	// those whose sealed body is in its journal-body file
	pendingBodySeqs map[uint64]bool
}

// The head file's document.
type recordChainHeadDocument struct {
	Version         int    `json:"version"`
	LogId           Id     `json:"log_id"`
	WriterSidecarId Id     `json:"writer_sidecar_id"`
	Seq             uint64 `json:"seq"`
	Leaf            []byte `json:"leaf"`
}

// One journal record's document: a signed entry with its head, and its key and salt, which the store seals at rest.
type recordJournalDocument struct {
	Version         int    `json:"version"`
	LogId           Id     `json:"log_id"`
	WriterSidecarId Id     `json:"writer_sidecar_id"`
	Seq             uint64 `json:"seq"`
	Leaf            []byte `json:"leaf"`
	EntryId         Id     `json:"entry_id"`
	Signed          []byte `json:"signed"`
	SealedBody      []byte `json:"sealed_body"`
	Key             []byte `json:"key"`
	Salt            []byte `json:"salt"`
	// the writer's id of a spooled capture this entry seals (RecordSealArgs.CaptureId), when it has one
	CaptureId []byte `json:"capture_id,omitempty"`
	// RecordEntry.version where it is not 1: 2 for an agent-signed body (record_agent_body.go)
	EntryVersion uint32 `json:"entry_version,omitempty"`
	// a sealed body in its journal-body file in place of SealedBody, which is then empty: its size and SHA-256
	SealedBodyByteCount int64  `json:"sealed_body_byte_count,omitempty"`
	SealedBodySha256    []byte `json:"sealed_body_sha256,omitempty"`
}

// The chains of writerSidecarId, this sidecar, in store, the record component's sealed directory.
func NewRecordChainStore(store SidecarStore, writerSidecarId Id) *RecordChainStore {
	return &RecordChainStore{
		store:           store,
		writerSidecarId: writerSidecarId,
		logChains:       map[Id]*recordChain{},
	}
}

// The writer whose chains these are.
func (self *RecordChainStore) WriterSidecarId() Id {
	return self.writerSidecarId
}

// An id as the chain files name it: 32 lowercase hex characters.
func recordChainIdText(id Id) string {
	return hex.EncodeToString(id[:])
}

// The head file of a log.
func recordChainHeadName(logId Id) string {
	return recordChainIdText(logId)
}

// The journal record of a log's seq.
func recordJournalName(logId Id, seq uint64) string {
	return fmt.Sprintf("%s/%s/%0*d", recordJournalDirectory, recordChainIdText(logId), recordChainSeqDigitCount, seq)
}

// The journal-body file of a log's seq.
func recordJournalBodyName(logId Id, seq uint64) string {
	return fmt.Sprintf("%s/%s/%0*d", recordJournalBodyDirectory, recordChainIdText(logId), recordChainSeqDigitCount, seq)
}

// A journal record's sealed body file, nil for one that holds its sealed body.
func (self *recordJournalDocument) bodyFile() *recordBodyFile {
	if self.SealedBodyByteCount == 0 {
		return nil
	}
	return &recordBodyFile{name: recordJournalBodyName(self.LogId, self.Seq), byteCount: self.SealedBodyByteCount, sha256: self.SealedBodySha256}
}

// The log's chain, made on first use. Takes the state lock alone, and no I/O.
func (self *RecordChainStore) chain(logId Id) *recordChain {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	chain, ok := self.logChains[logId]
	if !ok {
		chain = &recordChain{logId: logId, hookKey: recordChainIdText(logId)}
		self.logChains[logId] = chain
	}
	return chain
}

// The whole file at name, nil with no error when there is none.
func (self *RecordChainStore) readFile(name string) ([]byte, error) {
	reader, err := self.store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	content, err := io.ReadAll(io.LimitReader(reader, recordChainMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if recordChainMaxByteCount < len(content) {
		return nil, fmt.Errorf("%w: %s is past its bound", ErrRecordChainCorrupt, name)
	}
	return content, nil
}

// Replaces name with content, durably, by a sync other writers may share: when this returns nil, a power cut keeps it.
func (self *RecordChainStore) writeFile(name string, content []byte) error {
	return CommitSidecarStoreBatch(self.store, func(batch *SidecarStoreBatch) { batch.Put(self.store, name, content) })
}

// Takes names away, in order, durably, as writeFile writes them. A file writeFile wrote is removed here, never by the
// store alone, which would have to cut the network's log first.
func (self *RecordChainStore) removeFiles(names ...string) error {
	return CommitSidecarStoreBatch(self.store, func(batch *SidecarStoreBatch) {
		for _, name := range names {
			batch.Remove(self.store, name)
		}
	})
}

// Decodes a chain file exactly, refusing a field it does not name.
func recordChainDecode(content []byte, document any) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(document); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

// A journal record's document, checked against itself: its log and writer this chain's, its Signed a header of that
// writer and log at its seq, and its leaf that header's. A record that is not is corrupt.
func (self *RecordChainStore) decodeJournal(logId Id, seq uint64, content []byte) (*recordJournalDocument, error) {
	document := &recordJournalDocument{}
	if err := recordChainDecode(content, document); err != nil {
		return nil, fmt.Errorf("%w: journal record %d: %v", ErrRecordChainCorrupt, seq, err)
	}
	if document.Version != recordChainFileVersion || document.LogId != logId || document.WriterSidecarId != self.writerSidecarId ||
		document.Seq != seq || len(document.Key) != RecordKeyByteCount || len(document.Salt) != RecordSaltByteCount {
		return nil, fmt.Errorf("%w: journal record %d is not this chain's", ErrRecordChainCorrupt, seq)
	}
	if document.SealedBodyByteCount != 0 && (document.SealedBodyByteCount < recordSealedBodyMinByteCount ||
		len(document.SealedBodySha256) != sha256.Size || len(document.SealedBody) != 0) {
		return nil, fmt.Errorf("%w: journal record %d names its body's file amiss", ErrRecordChainCorrupt, seq)
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(document.Signed, signed); err != nil {
		return nil, fmt.Errorf("%w: journal record %d: %v", ErrRecordChainCorrupt, seq, err)
	}
	header, err := ParseStoredRecordHeader(signed.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: journal record %d: %v", ErrRecordChainCorrupt, seq, err)
	}
	leaf := header.LeafHash()
	if !bytes.Equal(document.Leaf, leaf[:]) || header.Header.GetSeq() != seq ||
		!bytes.Equal(header.Header.GetLogId(), logId[:]) || !bytes.Equal(header.Header.GetEntryId(), document.EntryId[:]) ||
		!bytes.Equal(header.Header.GetWriterSidecarId(), self.writerSidecarId[:]) {
		return nil, fmt.Errorf("%w: journal record %d does not hold its own header", ErrRecordChainCorrupt, seq)
	}
	return document, nil
}

// The prev_sha256 of a journal record's header.
func recordJournalPrev(document *recordJournalDocument) ([sha256.Size]byte, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(document.Signed, signed); err != nil {
		return [sha256.Size]byte{}, err
	}
	header, err := ParseStoredRecordHeader(signed.GetBody())
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return [sha256.Size]byte(header.Header.GetPrevSha256()), nil
}

// The seqs of a log's journal records, ascending.
func (self *RecordChainStore) journalSeqs(logId Id) ([]uint64, error) {
	prefix := recordJournalDirectory + "/" + recordChainIdText(logId) + "/"
	entries, err := self.store.List(prefix)
	if err != nil {
		return nil, err
	}
	seqs := []uint64{}
	for _, entry := range entries {
		text := strings.TrimPrefix(entry.Name, prefix)
		seq, err := strconv.ParseUint(text, 10, 64)
		if err != nil || len(text) != recordChainSeqDigitCount || seq == 0 {
			return nil, fmt.Errorf("%w: a journal file named %q", ErrRecordChainCorrupt, entry.Name)
		}
		seqs = append(seqs, seq)
	}
	slices.Sort(seqs)
	return seqs, nil
}

// What a log's files hold: its head, the higher of the head file's and the journal's newest record; the head file's
// seq; and the journal's records not yet acknowledged.
type recordChainFiles struct {
	head            RecordChainHead
	headFileSeq     uint64
	pendingSeqLeafs map[uint64][sha256.Size]byte
	pendingBodySeqs map[uint64]bool
}

// Loads the log's chain from its files before any step that writes them, so nothing writes them while they are read:
// once, and again after a failed sync took entries back.
func (self *RecordChainStore) ensureLoaded(chain *recordChain) error {
	loaded := func(epoch uint64) bool {
		chain.stateLock.Lock()
		defer chain.stateLock.Unlock()
		return chain.loaded && chain.epoch == epoch
	}
	if loaded(SidecarStoreEpoch(self.store)) {
		return nil
	}
	chain.loadLock.Lock()
	defer chain.loadLock.Unlock()
	// read under the lock and before the files, so loads only go forward and one a failed sync overtakes is made again
	epoch := SidecarStoreEpoch(self.store)
	if loaded(epoch) {
		return nil
	}
	chain.headLock.Lock()
	defer chain.headLock.Unlock()
	files, err := self.readChain(chain.logId)
	if err != nil {
		return err
	}
	chain.stateLock.Lock()
	defer chain.stateLock.Unlock()
	chain.epoch = epoch
	chain.head = files.head
	chain.headFileSeq = files.headFileSeq
	chain.pendingSeqLeafs = files.pendingSeqLeafs
	chain.pendingBodySeqs = files.pendingBodySeqs
	chain.loaded = true
	return nil
}

// Reads a log's head file and journal: two records at adjacent seqs must chain, as must the record just above the
// head file on it, and a record at the head file's seq must hold its leaf.
func (self *RecordChainStore) readChain(logId Id) (*recordChainFiles, error) {
	head := RecordChainHead{}
	content, err := self.readFile(recordChainHeadName(logId))
	if err != nil {
		return nil, err
	}
	if content != nil {
		document := &recordChainHeadDocument{}
		if err := recordChainDecode(content, document); err != nil {
			return nil, fmt.Errorf("%w: head: %v", ErrRecordChainCorrupt, err)
		}
		if document.Version != recordChainFileVersion || document.LogId != logId ||
			document.WriterSidecarId != self.writerSidecarId || document.Seq == 0 || len(document.Leaf) != sha256.Size {
			return nil, fmt.Errorf("%w: the head is not this chain's", ErrRecordChainCorrupt)
		}
		head = RecordChainHead{Seq: document.Seq, Leaf: [sha256.Size]byte(document.Leaf)}
	}
	headFile := head

	seqs, err := self.journalSeqs(logId)
	if err != nil {
		return nil, err
	}
	pendingSeqLeafs := map[uint64][sha256.Size]byte{}
	pendingBodySeqs := map[uint64]bool{}
	var previous *recordJournalDocument
	for _, seq := range seqs {
		content, err := self.readFile(recordJournalName(logId, seq))
		if err != nil {
			return nil, err
		}
		if content == nil {
			return nil, fmt.Errorf("%w: journal record %d went while it was read", ErrRecordChainCorrupt, seq)
		}
		document, err := self.decodeJournal(logId, seq, content)
		if err != nil {
			return nil, err
		}
		leaf := [sha256.Size]byte(document.Leaf)
		// a record chains on the record or head file at the seq below it, whichever holds that seq
		var below []byte
		switch {
		case previous != nil && previous.Seq+1 == seq:
			below = previous.Leaf
		case 0 < headFile.Seq && headFile.Seq+1 == seq:
			below = headFile.Leaf[:]
		}
		if below != nil {
			prev, err := recordJournalPrev(document)
			if err != nil || !bytes.Equal(prev[:], below) {
				return nil, fmt.Errorf("%w: journal record %d does not chain on seq %d", ErrRecordChainCorrupt, seq, seq-1)
			}
		}
		if seq == head.Seq && leaf != head.Leaf {
			return nil, fmt.Errorf("%w: journal record %d is not the head's entry", ErrRecordChainCorrupt, seq)
		}
		if head.Seq < seq {
			head = RecordChainHead{Seq: seq, Leaf: leaf}
		}
		pendingSeqLeafs[seq] = leaf
		if document.bodyFile() != nil {
			pendingBodySeqs[seq] = true
		}
		previous = document
		clear(document.Key)
		clear(document.Salt)
	}
	// a body file no record names is a kill's leftover: one between an append's body and its record, or an
	// acknowledgment's record and its body
	bodyPrefix := recordJournalBodyDirectory + "/" + recordChainIdText(logId) + "/"
	bodies, err := self.store.List(bodyPrefix)
	if err != nil {
		return nil, err
	}
	for _, body := range bodies {
		seq, err := strconv.ParseUint(strings.TrimPrefix(body.Name, bodyPrefix), 10, 64)
		if err == nil && pendingBodySeqs[seq] && body.Name == recordJournalBodyName(logId, seq) {
			continue
		}
		if err := self.store.Remove(body.Name); err != nil {
			return nil, err
		}
	}
	return &recordChainFiles{head: head, headFileSeq: headFile.Seq, pendingSeqLeafs: pendingSeqLeafs, pendingBodySeqs: pendingBodySeqs}, nil
}

// Changes the chain's fields after a batch begun at epoch, unless they were loaded again since: that load read what
// the batch left.
func (self *recordChain) publish(epoch uint64, change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.epoch == epoch {
		change()
	}
}

// The log's chain head, its newest entry durable or on its way there: seq 0 for a log this writer has never written.
func (self *RecordChainStore) Head(logId Id) (RecordChainHead, error) {
	chain := self.chain(logId)
	if err := self.ensureLoaded(chain); err != nil {
		return RecordChainHead{}, err
	}
	chain.stateLock.Lock()
	defer chain.stateLock.Unlock()
	return chain.head, nil
}

// One append to one or more logs' chains, kept or lost whole on a store whose batches are (SidecarStoreIsAtomic): each
// log's next entries, staged in order, and whatever else its caller puts in the batch. It holds the appendLock of each
// log it staged an entry for, until the append or an abandon. So whoever stages for several logs at once lets one such
// append run at a time, as the writer's sealLock does. Not safe for concurrent use.
type recordChainAppend struct {
	chains *RecordChainStore
	batch  *SidecarStoreBatch
	// the chains whose appendLock it holds, in the order taken
	staged   []*recordChain
	logHeads map[Id]RecordChainHead
	entries  []*RecordSealedEntry
	// nil until the append
	commit *SidecarStoreCommit
}

// Begins an append, before anything it builds on is read.
func (self *RecordChainStore) beginAppend() *recordChainAppend {
	return &recordChainAppend{chains: self, batch: NewSidecarStoreBatch(self.store), logHeads: map[Id]RecordChainHead{}}
}

// Takes the log's next (seq, prev_sha256), after any staged here, hands them to build, which signs the entry, and
// stages the journal record of what it returns.
func (self *recordChainAppend) stage(logId Id, build func(seq uint64, prev [sha256.Size]byte) (*RecordSealedEntry, error)) (*RecordSealedEntry, error) {
	head, ok := self.logHeads[logId]
	if !ok {
		chain := self.chains.chain(logId)
		chain.appendLock.Lock()
		self.staged = append(self.staged, chain)
		if err := self.chains.ensureLoaded(chain); err != nil {
			return nil, err
		}
		// only an append or an adoption moves the head, and either holds appendLock
		head = func() RecordChainHead {
			chain.stateLock.Lock()
			defer chain.stateLock.Unlock()
			return chain.head
		}()
	}
	if head.Seq == ^uint64(0) {
		return nil, fmt.Errorf("%w: the chain has no seq left", ErrRecordSealInvalid)
	}
	seq := head.Seq + 1
	entry, err := build(seq, head.Leaf)
	if err != nil {
		return nil, err
	}
	self.entries = append(self.entries, entry)
	if entry.Seq != seq || entry.LogId != logId {
		return nil, fmt.Errorf("%w: built seq %d of another log, for seq %d", ErrRecordSealInvalid, entry.Seq, seq)
	}
	content, err := self.chains.encodeJournal(entry)
	if err != nil {
		return nil, err
	}
	defer clear(content)
	self.batch.Put(self.chains.store, recordJournalName(logId, seq), content)
	self.logHeads[logId] = RecordChainHead{Seq: seq, Leaf: entry.Leaf}
	return entry, nil
}

// A sealed entry's journal record.
func (self *RecordChainStore) encodeJournal(entry *RecordSealedEntry) ([]byte, error) {
	document := &recordJournalDocument{
		Version:         recordChainFileVersion,
		LogId:           entry.LogId,
		WriterSidecarId: self.writerSidecarId,
		Seq:             entry.Seq,
		Leaf:            entry.Leaf[:],
		EntryId:         entry.EntryId,
		Signed:          entry.Signed,
		SealedBody:      entry.SealedBody,
		Key:             entry.Key,
		Salt:            entry.Salt,
		CaptureId:       entry.CaptureId,
		EntryVersion:    recordJournalEntryVersion(entry.Version),
	}
	if entry.bodyFile != nil {
		// the sealed body went to its journal-body file as build sealed it: the record names it
		if entry.bodyFile.name != recordJournalBodyName(entry.LogId, entry.Seq) || len(entry.SealedBody) != 0 {
			return nil, fmt.Errorf("%w: a body file for seq %d of another name", ErrRecordSealInvalid, entry.Seq)
		}
		document.SealedBodyByteCount, document.SealedBodySha256 = entry.bodyFile.byteCount, entry.bodyFile.sha256
	}
	content, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("record chain: %w", err)
	}
	return content, nil
}

// Puts everything staged in the network's log, in order, and lets the chains go: their next entries follow these. An
// error leaves each head where it was, so the next append takes the same seqs, and ErrSidecarStoreBatchStale says to
// build them all again. Nothing is durable before wait.
func (self *recordChainAppend) append() error {
	for _, chain := range self.staged {
		testHookBarrier("record.chain.fsync.before", chain.hookKey)
	}
	commit, err := self.batch.Append()
	if err != nil {
		if !SidecarStoreIsAtomic(self.chains.store) {
			// some first part of it may be in the files, which say what the chains hold now
			for _, chain := range self.staged {
				chain.stateLock.Lock()
				chain.loaded = false
				chain.stateLock.Unlock()
			}
		}
		self.abandon()
		return fmt.Errorf("record chain: journal: %w", err)
	}
	for _, entry := range self.entries {
		chain := self.chains.chain(entry.LogId)
		chain.publish(self.batch.epoch, func() {
			chain.head = RecordChainHead{Seq: entry.Seq, Leaf: entry.Leaf}
			chain.pendingSeqLeafs[entry.Seq] = entry.Leaf
			if entry.bodyFile != nil {
				chain.pendingBodySeqs[entry.Seq] = true
			}
		})
	}
	self.commit = commit
	self.release()
	return nil
}

// Lets the chains go with nothing appended, so the same seqs go again, and takes away the body files staged for them.
// Nothing to do after append, whether it failed or not.
func (self *recordChainAppend) abandon() {
	if len(self.staged) == 0 {
		return
	}
	for _, entry := range self.entries {
		if entry.bodyFile != nil {
			// still under appendLock, so no other entry has the name; one left goes at the next load
			_ = self.chains.store.Remove(entry.bodyFile.name)
		}
	}
	self.release()
}

// Lets the chains go.
func (self *recordChainAppend) release() {
	for _, chain := range slices.Backward(self.staged) {
		chain.appendLock.Unlock()
	}
	self.staged = nil
}

// Returns once every entry appended is durable: the entries' linearization point. After an error none of them is in
// force, and the chains are read from their files before their next step. The caller holds no lock another writer needs.
func (self *recordChainAppend) wait() error {
	if err := self.commit.Wait(); err != nil {
		return fmt.Errorf("record chain: journal: %w", err)
	}
	logIds := []Id{}
	for _, entry := range self.entries {
		if !slices.Contains(logIds, entry.LogId) {
			logIds = append(logIds, entry.LogId)
			testHookBarrier("record.chain.fsync.after", recordChainIdText(entry.LogId))
		}
	}
	return nil
}

// One entry's append and its wait. build may be called again, with the same seq or another.
func (self *RecordChainStore) append(logId Id, build func(seq uint64, prev [sha256.Size]byte) (*RecordSealedEntry, error)) (*RecordSealedEntry, error) {
	var entry *RecordSealedEntry
	err := retryStaleSidecarStore(context.Background(), self.store, func() error {
		appending := self.beginAppend()
		var err error
		if entry, err = appending.stage(logId, build); err != nil {
			appending.abandon()
			return err
		}
		if err := appending.append(); err != nil {
			return err
		}
		return appending.wait()
	})
	if err != nil {
		return nil, err
	}
	return entry, nil
}

// Every journaled entry of logId not yet acknowledged, in seq order, with exactly the bytes it was signed and sealed
// with: what a restarted writer re-sends when it does not know a push's outcome (D-MCP-10). Each holds its key and
// salt, which the caller clears once it is done with them.
func (self *RecordChainStore) Pending(logId Id) ([]*RecordSealedEntry, error) {
	var entries []*RecordSealedEntry
	err := retryStaleSidecarStore(context.Background(), self.store, func() error {
		epoch := SidecarStoreEpoch(self.store)
		var err error
		entries, err = self.readPending(logId)
		if SidecarStoreEpoch(self.store) == epoch {
			return err
		}
		// a failed sync took entries back while they were read
		for _, entry := range entries {
			entry.Clear()
		}
		entries = nil
		return ErrSidecarStoreBatchStale
	})
	return entries, err
}

// Pending, as the chain stands: a file reads as it was appended, so an entry read here is durable.
func (self *RecordChainStore) readPending(logId Id) ([]*RecordSealedEntry, error) {
	chain := self.chain(logId)
	if err := self.ensureLoaded(chain); err != nil {
		return nil, err
	}
	pending := func(seq uint64) bool {
		// Acknowledge publishes a removal only after it succeeds. Wait for that publication on a missing file.
		chain.headLock.Lock()
		defer chain.headLock.Unlock()
		chain.stateLock.Lock()
		defer chain.stateLock.Unlock()
		_, ok := chain.pendingSeqLeafs[seq]
		return ok
	}
	seqs := func() []uint64 {
		chain.stateLock.Lock()
		defer chain.stateLock.Unlock()
		seqs := make([]uint64, 0, len(chain.pendingSeqLeafs))
		for seq := range chain.pendingSeqLeafs {
			seqs = append(seqs, seq)
		}
		return seqs
	}()
	slices.Sort(seqs)
	entries := make([]*RecordSealedEntry, 0, len(seqs))
	for _, seq := range seqs {
		content, err := self.readFile(recordJournalName(logId, seq))
		if err != nil {
			return nil, err
		}
		if content == nil {
			if !pending(seq) {
				continue
			}
			return nil, fmt.Errorf("%w: journal record %d is gone", ErrRecordChainCorrupt, seq)
		}
		document, err := self.decodeJournal(logId, seq, content)
		clear(content)
		if err != nil {
			return nil, err
		}
		// the record's keys come back out of local state: the writer's unwrap of them
		testHookSecret("record_entry_key", document.Key)
		testHookSecret("record_entry_salt", document.Salt)
		entries = append(entries, &RecordSealedEntry{
			LogId:      logId,
			EntryId:    document.EntryId,
			Seq:        seq,
			Leaf:       [sha256.Size]byte(document.Leaf),
			Signed:     document.Signed,
			SealedBody: document.SealedBody,
			Key:        document.Key,
			Salt:       document.Salt,
			CaptureId:  document.CaptureId,
			Version:    document.EntryVersion,
			// a sealed body in its file stays there: a push reads it back (owner decision 815)
			bodyFile: document.bodyFile(),
		})
	}
	return entries, nil
}

// The logs with a journal record not yet acknowledged, whose entries a restarted writer replays.
func (self *RecordChainStore) PendingLogIds() ([]Id, error) {
	return self.logIdsUnder(recordJournalDirectory)
}

// The logs with a file in directory, whose files are named directory/<log_id>/<number>.
func (self *RecordChainStore) logIdsUnder(directory string) ([]Id, error) {
	entries, err := self.store.List(directory + "/")
	if err != nil {
		return nil, err
	}
	logIds := []Id{}
	for _, entry := range entries {
		parts := strings.Split(entry.Name, "/")
		if len(parts) != 3 {
			return nil, fmt.Errorf("%w: a file of %s named %q", ErrRecordChainCorrupt, directory, entry.Name)
		}
		logIdBytes, err := hex.DecodeString(parts[1])
		if err != nil || len(logIdBytes) != len(Id{}) || parts[1] != strings.ToLower(parts[1]) {
			return nil, fmt.Errorf("%w: a directory of %s named %q", ErrRecordChainCorrupt, directory, parts[1])
		}
		logId := Id(logIdBytes)
		if !slices.Contains(logIds, logId) {
			logIds = append(logIds, logId)
		}
	}
	return logIds, nil
}

// Drops seqs' journal records once their entries are committed or found in a stream, keeping the head: when a
// dropped record holds a seq above the head file's, the head file takes it first, so the head survives the
// record. A seq the journal does not hold is skipped, so an acknowledgment may repeat.
func (self *RecordChainStore) Acknowledge(logId Id, seqs []uint64) error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error { return self.acknowledge(logId, seqs) })
}

// Acknowledge in one batch, which a sync that fails first turns away.
func (self *RecordChainStore) acknowledge(logId Id, seqs []uint64) error {
	chain := self.chain(logId)
	batch := NewSidecarStoreBatch(self.store)
	if err := self.ensureLoaded(chain); err != nil {
		return err
	}
	chain.headLock.Lock()
	defer chain.headLock.Unlock()
	held := []uint64{}
	var highest RecordChainHead
	var headFileSeq uint64
	func() {
		chain.stateLock.Lock()
		defer chain.stateLock.Unlock()
		for _, seq := range seqs {
			leaf, ok := chain.pendingSeqLeafs[seq]
			if ok && !slices.Contains(held, seq) {
				held = append(held, seq)
				if highest.Seq < seq {
					highest = RecordChainHead{Seq: seq, Leaf: leaf}
				}
			}
		}
		headFileSeq = chain.headFileSeq
	}()
	if len(held) == 0 {
		return nil
	}
	raisesHead := headFileSeq < highest.Seq
	if raisesHead {
		content, err := self.encodeHead(logId, highest)
		if err != nil {
			return err
		}
		batch.Put(self.store, recordChainHeadName(logId), content)
		testHookBarrier("record.chain.head.before", chain.hookKey)
	}
	for _, seq := range held {
		batch.Remove(self.store, recordJournalName(logId, seq))
	}
	// After an error every seq stays pending, whatever a store that writes one file at a time removed: a retry removes
	// them all again before the writer drops its plan.
	if err := batch.Commit(); err != nil {
		return fmt.Errorf("record chain: %w", err)
	}
	if raisesHead {
		testHookBarrier("record.chain.head.after", chain.hookKey)
	}
	// the files are gone whatever the epoch did since, and a load waits for headLock
	chain.stateLock.Lock()
	defer chain.stateLock.Unlock()
	for _, seq := range held {
		delete(chain.pendingSeqLeafs, seq)
		delete(chain.pendingBodySeqs, seq)
	}
	chain.headFileSeq = max(chain.headFileSeq, highest.Seq)
	// a record's body file stays for removeBodies, so a committed push sent again still finds its bodies
	return nil
}

// Takes away the journal-body files of acknowledged seqs once nothing will send their bodies again: the writer's
// settled plan (record_batch.go's finishCommittedPlan). A file a failure leaves, no record naming it, goes when the log
// next loads.
func (self *RecordChainStore) removeBodies(logId Id, seqs []uint64) error {
	for _, seq := range seqs {
		if err := self.store.Remove(recordJournalBodyName(logId, seq)); err != nil {
			return fmt.Errorf("record chain: %w", err)
		}
	}
	return nil
}

// The log's head file holding head.
func (self *RecordChainStore) encodeHead(logId Id, head RecordChainHead) ([]byte, error) {
	content, err := json.Marshal(&recordChainHeadDocument{
		Version:         recordChainFileVersion,
		LogId:           logId,
		WriterSidecarId: self.writerSidecarId,
		Seq:             head.Seq,
		Leaf:            head.Leaf[:],
	})
	if err != nil {
		return nil, fmt.Errorf("record chain: %w", err)
	}
	return content, nil
}

// Writes head as the log's head file, durably, under headLock, so the head file only rises.
func (self *RecordChainStore) writeHeadWithLock(chain *recordChain, head RecordChainHead) error {
	content, err := self.encodeHead(chain.logId, head)
	if err != nil {
		return err
	}
	testHookBarrier("record.chain.head.before", chain.hookKey)
	if err := self.writeFile(recordChainHeadName(chain.logId), content); err != nil {
		return fmt.Errorf("record chain: head: %w", err)
	}
	testHookBarrier("record.chain.head.after", chain.hookKey)
	chain.stateLock.Lock()
	defer chain.stateLock.Unlock()
	chain.headFileSeq = max(chain.headFileSeq, head.Seq)
	return nil
}

// Raises the log's head to head when its seq is higher, durably, and answers whether it did: a restarted direct
// writer's newest entry in its own stream, so its next entry chains on what readers hold rather than on a head its
// local state lost. A head at a seq this chain holds with another leaf is ErrRecordChainForked, and the head here
// stands.
func (self *RecordChainStore) Adopt(logId Id, head RecordChainHead) (bool, error) {
	chain := self.chain(logId)
	chain.appendLock.Lock()
	defer chain.appendLock.Unlock()
	if err := self.ensureLoaded(chain); err != nil {
		return false, err
	}
	chain.headLock.Lock()
	defer chain.headLock.Unlock()
	raise, err := func() (bool, error) {
		chain.stateLock.Lock()
		defer chain.stateLock.Unlock()
		if head.Seq == chain.head.Seq && head.Leaf != chain.head.Leaf {
			return false, fmt.Errorf("%w: seq %d", ErrRecordChainForked, head.Seq)
		}
		if leaf, ok := chain.pendingSeqLeafs[head.Seq]; ok && leaf != head.Leaf {
			return false, fmt.Errorf("%w: seq %d", ErrRecordChainForked, head.Seq)
		}
		return chain.head.Seq < head.Seq, nil
	}()
	if err != nil || !raise {
		return false, err
	}
	if err := self.writeHeadWithLock(chain, head); err != nil {
		return false, err
	}
	chain.stateLock.Lock()
	defer chain.stateLock.Unlock()
	chain.head = head
	return true, nil
}

// Reads this writer's own stream of logId and adopts its newest entry of this chain (Adopt), answering whether the
// head rose. identityKey is this sidecar's Ed25519 public key, which every entry it adopts must verify under.
func (self *RecordChainStore) AdoptStream(ctx context.Context, streams RecordStreams, logId Id, identityKey []byte) (bool, error) {
	read, err := self.readWriterStream(ctx, streams, logId, identityKey)
	if err != nil || read.head == nil {
		return false, err
	}
	return self.Adopt(logId, *read.head)
}

// The authenticated files in a writer's canonical stream. A counter-only read needs no entry contents.
type recordWriterStreamRead struct {
	logId           Id
	writerSidecarId Id
	identityKey     []byte
	localHead       RecordChainHead
	// A fresh reconciliation after adoption visits verified own entries without retaining old versions.
	restored func(seq uint64, leaf [sha256.Size]byte, entry []byte)

	counter        uint64
	head           *RecordChainHead
	headCounter    uint64
	missingCounter uint64
}

// A signed file creation reserves its path even if a later removal destroyed its content. An ingested entry
// reserves a path too, but only this writer's own verified header can advance its chain.
func (self *recordWriterStreamRead) file(counter uint64, entry []byte) error {
	self.counter = max(self.counter, counter)
	if self.identityKey == nil {
		return nil
	}
	seq, leaf, ok := recordStreamEntryOf(entry, self.logId, self.writerSidecarId, self.identityKey)
	if !ok {
		return nil
	}
	if self.restored != nil {
		self.restored(seq, leaf, entry)
		return nil
	}
	if seq == self.localHead.Seq && leaf != self.localHead.Leaf {
		return fmt.Errorf("%w: local and stream entries at sequence %d", ErrRecordChainForked, seq)
	}
	if self.head == nil || self.head.Seq < seq {
		self.head = &RecordChainHead{Seq: seq, Leaf: leaf}
		self.headCounter = counter
	} else if self.head.Seq == seq {
		if self.head.Leaf != leaf {
			return fmt.Errorf("%w: stream sequence %d", ErrRecordChainForked, seq)
		}
		// A replay of the same header farther along the stream cannot vouch for files in between.
		self.headCounter = min(self.headCounter, counter)
	}
	return nil
}

// Uses the binding's incremental reader when available, otherwise visits the entries returned by the stream.
func (self *recordWriterStreamRead) read(ctx context.Context, streams RecordStreams) error {
	if binding, ok := streams.(interface {
		readWriterStream(context.Context, *recordWriterStreamRead) error
	}); ok {
		return binding.readWriterStream(ctx, self)
	}
	versions, err := streams.ReadStream(ctx, self.logId, self.writerSidecarId, 0)
	if err != nil {
		return err
	}
	defer CloseRecordStreamVersions(versions)
	for _, version := range versions {
		for _, entry := range version.Entries {
			counter, _ := RecordStreamPathCounter(entry.Path)
			// a small entry, parsed: read whole here, one at a time (record_seam.go's file header)
			entryBytes, err := RecordStreamBytes(entry.Entry)
			if err != nil {
				return err
			}
			if err := self.file(counter, entryBytes); err != nil {
				return err
			}
		}
	}
	return nil
}

// The newest verified entry of this chain in its own stream. The read goes directly to the writer's ref: discovery
// can lag a commit or omit a stream. An exact replay of an older entry cannot lower the head.
func RecordStreamChainHead(ctx context.Context, streams RecordStreams, logId Id, writerSidecarId Id, identityKey []byte) (*RecordChainHead, bool, error) {
	read, err := readRecordWriterChain(ctx, streams, logId, writerSidecarId, identityKey, RecordChainHead{}, 0)
	if err != nil {
		return nil, false, err
	}
	return read.head, read.head != nil, nil
}

// Recovers the writer's signed head. Every removed file must be covered by that head's counter or the committed counter.
func readRecordWriterChain(ctx context.Context, streams RecordStreams, logId Id, writerSidecarId Id, identityKey []byte, localHead RecordChainHead, committedCounter uint64) (*recordWriterStreamRead, error) {
	if len(identityKey) != bridge.SigningPublicKeyByteCount {
		return nil, fmt.Errorf("%w: invalid record writer identity key", ErrRecordDraftInvalid)
	}
	read := &recordWriterStreamRead{logId: logId, writerSidecarId: writerSidecarId, identityKey: identityKey, localHead: localHead}
	if err := read.read(ctx, streams); err != nil {
		return nil, err
	}
	if max(read.headCounter, committedCounter) < read.missingCounter {
		return nil, fmt.Errorf("%w: cannot recover the writer's chain through removed stream file %d", ErrRecordStreamsUnavailable, read.missingCounter)
	}
	return read, nil
}

// A committed stream counter carrying the writer's durable head can account for removed files through that counter.
// An older chain, or a legacy counter with no paired head, still needs the stream's signed evidence.
func (self *RecordChainStore) readWriterStream(ctx context.Context, streams RecordStreams, logId Id, identityKey []byte) (*recordWriterStreamRead, error) {
	local, err := self.Head(logId)
	if err != nil {
		return nil, err
	}
	counter, err := self.storedCounter(logId)
	if err != nil {
		return nil, err
	}
	var committed uint64
	if head := counter.Chain; head != nil && (head.Seq < local.Seq || (head.Seq == local.Seq && bytes.Equal(head.Leaf, local.Leaf[:]))) {
		committed = counter.Counter
	}
	read, err := readRecordWriterChain(ctx, streams, logId, self.writerSidecarId, identityKey, local, committed)
	if err != nil {
		return nil, err
	}
	read.counter = max(read.counter, counter.Counter)
	return read, nil
}

// The seq and leaf of a stream entry's header when it verifies as writerSidecarId's entry in logId under
// identityKey; false for anything else, such as another writer's entry an ingester keeps there.
func recordStreamEntryOf(entryBytes []byte, logId Id, writerSidecarId Id, identityKey []byte) (uint64, [sha256.Size]byte, bool) {
	entry := &protocol.RecordEntry{}
	if err := proto.Unmarshal(entryBytes, entry); err != nil || entry.GetHeader() == nil {
		return 0, [sha256.Size]byte{}, false
	}
	header, err := ParseStoredRecordHeader(entry.GetHeader().GetBody())
	if err != nil || !bytes.Equal(header.Header.GetLogId(), logId[:]) ||
		!bytes.Equal(header.Header.GetWriterSidecarId(), writerSidecarId[:]) ||
		!bytes.Equal(entry.GetHeader().GetSignerId(), writerSidecarId[:]) {
		return 0, [sha256.Size]byte{}, false
	}
	err = bridge.VerifySigned(entry.GetHeader(), RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, identityKey)
	if err != nil {
		return 0, [sha256.Size]byte{}, false
	}
	return header.Header.GetSeq(), header.LeafHash(), true
}

// A sealed entry's version as its journal record keeps it: nothing for version 1, so a record written before the
// agent-signed versions existed and one written since read alike.
func recordJournalEntryVersion(version uint32) uint32 {
	if version <= recordEntryVersion {
		return 0
	}
	return version
}
