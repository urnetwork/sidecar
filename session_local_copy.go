//go:build !ios_extension && !sidecar_http

// This device's own copy of session text (DESIGN-COMPUTE §24.5, §24.7): the bodies of the runs it wrote or has shown,
// sealed at rest under the session component's directory, so a thread opens and pages back without a request, and
// without keeping what it paged past in memory. It is a cache of the vault, never a source of truth: every entry in it
// was signed and committed, or verified as it was fetched, before it came here, and losing a file costs one fetch.
//
//	layout    copy/<log>/<run>/n/<first>-<last>  nodes of the run whose seqs lie in the range, one file for the
//	                                             LocalCopySegmentNodeCount and LocalCopySegmentByteCount of them that
//	                                             were filed together; a file short of both is written again with the
//	                                             next ones, so a run's files stay few
//	          copy/<log>/<run>/b/<entry id>      one session_blob, its piece's place in its part and its content
//	written   by the record's writer as a push commits, before the journal lets the entries go (recordWriter's
//	          committedEntries), and by a page read with what it had to fetch (session_page.go)
//	erased    the copy of an entry goes with the sync that shows the entry erased or expired (§24.10, §37.9's purge of
//	          each device's cache of bodies), before anything reads the log again
//	bound     LocalCopyByteCount in all, past which the runs used longest ago go whole; 0 keeps no copy
//
// Each run's files are changed and read under that run's own lock, held across the store's I/O, so runs do not wait on
// one another. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// The copy's directory in the session component's.
const sessionLocalCopyDirectory = "copy"

// A file of the copy that does not read as it was written: it is taken away, and its entries are fetched again.
var errSessionLocalCopy = errors.New("session local copy: a file that does not read")

// One node in the copy: its header as signed, and its body as the reader opened it.
type sessionCopyNode struct {
	Seq     uint64
	EntryId Id
	// The header's Signed, which a page read before the log's first sync shows the node by.
	Signed []byte
	Body   []byte
}

// One blob in the copy: its place in its part, and its content's size and digest.
type sessionCopyBlob struct {
	PartSha256    [sha256.Size]byte
	Index         uint32
	Count         uint32
	Size          int64
	ContentSha256 [sha256.Size]byte
}

// A run in the copy.
type sessionCopyKey struct {
	logId Id
	runId Id
}

// The files of one run, listed once and kept as they change.
type sessionCopyRun struct {
	key sessionCopyKey
	// when the run was last written or read, in the copy's own count
	usedCount atomic.Uint64

	// held across the store's I/O on this run's files
	fileLock sync.Mutex
	// guarded by fileLock
	listed    bool
	segments  []*sessionCopySegment
	blobSizes map[Id]int64
	removed   bool

	byteCount atomic.Int64
}

// One file of nodes.
type sessionCopySegment struct {
	name      string
	first     uint64
	last      uint64
	byteCount int64
}

// The copy of one network's session text.
type sessionLocalCopy struct {
	store    SidecarStore
	settings *SessionSettings

	usedCount atomic.Uint64

	stateLock sync.Mutex
	listed    bool
	runs      map[sessionCopyKey]*sessionCopyRun
}

// The copy in store, the session component's directory. Nothing is read until its first use.
func newSessionLocalCopy(store SidecarStore, settings *SessionSettings) *sessionLocalCopy {
	return &sessionLocalCopy{store: store, settings: settings, runs: map[sessionCopyKey]*sessionCopyRun{}}
}

// Whether the copy keeps anything. A nil copy keeps nothing.
func (self *sessionLocalCopy) keeps() bool {
	return self != nil && self.store != nil && 0 < self.settings.LocalCopyByteCount
}

// The directory of a run's files.
func (self sessionCopyKey) directory() string {
	return sessionLocalCopyDirectory + "/" + hex.EncodeToString(self.logId[:]) + "/" + hex.EncodeToString(self.runId[:])
}

// The run's node file for seqs first to last.
func (self sessionCopyKey) segmentName(first uint64, last uint64) string {
	return fmt.Sprintf("%s/n/%016x-%016x", self.directory(), first, last)
}

// The run's file for a blob.
func (self sessionCopyKey) blobName(entryId Id) string {
	return self.directory() + "/b/" + hex.EncodeToString(entryId[:])
}

// An id from its 32 hex digits.
func sessionCopyId(text string) (Id, bool) {
	content, err := hex.DecodeString(text)
	if err != nil || len(content) != len(Id{}) {
		return Id{}, false
	}
	return Id(content), true
}

// The runs that have a file, found once by listing the directory.
func (self *sessionLocalCopy) ensureListed() error {
	listed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.listed
	}()
	if listed {
		return nil
	}
	entries, err := self.store.List(sessionLocalCopyDirectory + "/")
	if err != nil {
		return err
	}
	byteCounts := map[sessionCopyKey]int64{}
	for _, entry := range entries {
		parts := strings.Split(entry.Name, "/")
		if len(parts) != 5 {
			continue
		}
		logId, logOk := sessionCopyId(parts[1])
		runId, runOk := sessionCopyId(parts[2])
		if logOk && runOk {
			byteCounts[sessionCopyKey{logId: logId, runId: runId}] += entry.ByteCount
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.listed {
		return nil
	}
	self.listed = true
	for key, byteCount := range byteCounts {
		run := self.runs[key]
		if run == nil {
			run = &sessionCopyRun{key: key}
			self.runs[key] = run
		}
		if run.byteCount.Load() == 0 {
			run.byteCount.Store(byteCount)
		}
	}
	return nil
}

// The run with its files listed and its lock held, which the caller releases; nil where the copy holds nothing of it
// and create is false.
func (self *sessionLocalCopy) acquire(key sessionCopyKey, create bool) (*sessionCopyRun, error) {
	if err := self.ensureListed(); err != nil {
		return nil, err
	}
	for {
		run := func() *sessionCopyRun {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			run := self.runs[key]
			if run == nil && create {
				run = &sessionCopyRun{key: key}
				self.runs[key] = run
			}
			return run
		}()
		if run == nil {
			return nil, nil
		}
		run.fileLock.Lock()
		if run.removed {
			// evicted while this waited for it
			run.fileLock.Unlock()
			continue
		}
		run.usedCount.Store(self.usedCount.Add(1))
		if err := self.listRunWithLock(run); err != nil {
			run.fileLock.Unlock()
			return nil, err
		}
		return run, nil
	}
}

// Lists the run's files at its first use.
func (self *sessionLocalCopy) listRunWithLock(run *sessionCopyRun) error {
	if run.listed {
		return nil
	}
	directory := run.key.directory()
	entries, err := self.store.List(directory + "/")
	if err != nil {
		return err
	}
	run.segments, run.blobSizes = nil, map[Id]int64{}
	byteCount := int64(0)
	for _, entry := range entries {
		kind, name, ok := strings.Cut(strings.TrimPrefix(entry.Name, directory+"/"), "/")
		if !ok {
			continue
		}
		byteCount += entry.ByteCount
		switch kind {
		case "n":
			firstText, lastText, _ := strings.Cut(name, "-")
			first, firstErr := strconv.ParseUint(firstText, 16, 64)
			last, lastErr := strconv.ParseUint(lastText, 16, 64)
			if firstErr == nil && lastErr == nil {
				run.segments = append(run.segments, &sessionCopySegment{name: entry.Name, first: first, last: last, byteCount: entry.ByteCount})
			}
		case "b":
			if entryId, ok := sessionCopyId(name); ok {
				run.blobSizes[entryId] = entry.ByteCount
			}
		}
	}
	run.sortSegments()
	run.byteCount.Store(byteCount)
	run.listed = true
	return nil
}

// Orders the node files by their first seq.
func (self *sessionCopyRun) sortSegments() {
	slices.SortFunc(self.segments, func(a *sessionCopySegment, b *sessionCopySegment) int { return cmp.Compare(a.first, b.first) })
}

// Files nodes of a run, in seq order: with the last file where it has room and they follow it, else as files of their
// own. A node the copy holds already may come again; a read takes either.
func (self *sessionLocalCopy) putNodes(logId Id, runId Id, nodes []*sessionCopyNode) error {
	if !self.keeps() || len(nodes) == 0 {
		return nil
	}
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, true)
	if err != nil {
		return err
	}
	err = func() error {
		defer run.fileLock.Unlock()
		nodes = slices.Clone(nodes)
		slices.SortFunc(nodes, func(a *sessionCopyNode, b *sessionCopyNode) int { return cmp.Compare(a.Seq, b.Seq) })
		var tail *sessionCopySegment
		if n := len(run.segments); 0 < n && run.segments[n-1].last < nodes[0].Seq && run.segments[n-1].byteCount < int64(self.settings.LocalCopySegmentByteCount) {
			held, err := self.readSegmentWithLock(run, run.segments[n-1])
			if err != nil {
				return err
			}
			if 0 < len(held) && len(held) < self.settings.LocalCopySegmentNodeCount {
				tail = run.segments[n-1]
				nodes = append(held, nodes...)
			}
		}
		for 0 < len(nodes) {
			count, byteCount := 0, 0
			for count < len(nodes) && count < max(1, self.settings.LocalCopySegmentNodeCount) && (count == 0 || byteCount < self.settings.LocalCopySegmentByteCount) {
				byteCount += len(nodes[count].Signed) + len(nodes[count].Body)
				count += 1
			}
			segment, err := self.writeSegmentWithLock(run, nodes[:count])
			if err != nil {
				return err
			}
			if tail != nil {
				// the new file holds the short one's nodes: a kill between the two leaves both, which read the same
				if tail.name != segment.name {
					if err := self.removeSegmentWithLock(run, tail); err != nil {
						return err
					}
				}
				tail = nil
			}
			nodes = nodes[count:]
		}
		return nil
	}()
	if err != nil {
		return err
	}
	return self.trim(run)
}

// Writes one node file, in place of the file of the same range.
func (self *sessionLocalCopy) writeSegmentWithLock(run *sessionCopyRun, nodes []*sessionCopyNode) (*sessionCopySegment, error) {
	content := []byte{}
	for _, node := range nodes {
		content = binary.AppendUvarint(content, node.Seq)
		content = append(content, node.EntryId[:]...)
		content = binary.AppendUvarint(content, uint64(len(node.Signed)))
		content = append(content, node.Signed...)
		content = binary.AppendUvarint(content, uint64(len(node.Body)))
		content = append(content, node.Body...)
	}
	defer clear(content)
	segment := &sessionCopySegment{first: nodes[0].Seq, last: nodes[len(nodes)-1].Seq, byteCount: int64(len(content))}
	segment.name = run.key.segmentName(segment.first, segment.last)
	if err := self.writeFile(segment.name, bytes.NewReader(content)); err != nil {
		return nil, err
	}
	if index := slices.IndexFunc(run.segments, func(held *sessionCopySegment) bool { return held.name == segment.name }); 0 <= index {
		run.byteCount.Add(-run.segments[index].byteCount)
		run.segments = slices.Delete(run.segments, index, index+1)
	}
	run.segments = append(run.segments, segment)
	run.sortSegments()
	run.byteCount.Add(segment.byteCount)
	return segment, nil
}

// Replaces name with source's bytes.
func (self *sessionLocalCopy) writeFile(name string, sources ...io.Reader) error {
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := io.Copy(writer, io.MultiReader(sources...)); err != nil {
		return err
	}
	return writer.Commit()
}

// Takes one node file away.
func (self *sessionLocalCopy) removeSegmentWithLock(run *sessionCopyRun, segment *sessionCopySegment) error {
	if err := self.store.Remove(segment.name); err != nil {
		return err
	}
	run.byteCount.Add(-segment.byteCount)
	run.segments = slices.DeleteFunc(run.segments, func(held *sessionCopySegment) bool { return held == segment })
	return nil
}

// A node file's nodes. One that does not read is taken away, and reads as none.
func (self *sessionLocalCopy) readSegmentWithLock(run *sessionCopyRun, segment *sessionCopySegment) ([]*sessionCopyNode, error) {
	reader, err := self.store.Open(segment.name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, self.removeSegmentWithLock(run, segment)
	}
	if err != nil {
		return nil, err
	}
	content, err := func() ([]byte, error) {
		defer reader.Close()
		return io.ReadAll(reader)
	}()
	if errors.Is(err, ErrSidecarStoreLocked) {
		return nil, err
	}
	nodes := []*sessionCopyNode{}
	if err == nil {
		nodes, err = sessionCopyDecode(content)
	}
	if err != nil {
		return nil, self.removeSegmentWithLock(run, segment)
	}
	return nodes, nil
}

// Reads a node file's bytes, which the nodes then share.
func sessionCopyDecode(content []byte) ([]*sessionCopyNode, error) {
	nodes := []*sessionCopyNode{}
	field := func() ([]byte, bool) {
		length, n := binary.Uvarint(content)
		if n <= 0 || uint64(len(content)-n) < length {
			return nil, false
		}
		value := content[n : n+int(length) : n+int(length)]
		content = content[n+int(length):]
		return value, true
	}
	for 0 < len(content) {
		node := &sessionCopyNode{}
		seq, n := binary.Uvarint(content)
		if n <= 0 || len(content) < n+len(Id{}) {
			return nil, errSessionLocalCopy
		}
		node.Seq, node.EntryId = seq, Id(content[n:n+len(Id{})])
		content = content[n+len(Id{}):]
		var signedOk, bodyOk bool
		if node.Signed, signedOk = field(); !signedOk {
			return nil, errSessionLocalCopy
		}
		if node.Body, bodyOk = field(); !bodyOk {
			return nil, errSessionLocalCopy
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

// The nodes the copy holds of the run at seqs, by entry id.
func (self *sessionLocalCopy) nodes(logId Id, runId Id, seqs []uint64) (map[Id]*sessionCopyNode, error) {
	held := map[Id]*sessionCopyNode{}
	if !self.keeps() || len(seqs) == 0 {
		return held, nil
	}
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, false)
	if run == nil || err != nil {
		return held, err
	}
	defer run.fileLock.Unlock()
	for _, segment := range slices.Clone(run.segments) {
		if !slices.ContainsFunc(seqs, func(seq uint64) bool { return segment.first <= seq && seq <= segment.last }) {
			continue
		}
		nodes, err := self.readSegmentWithLock(run, segment)
		if err != nil {
			return nil, err
		}
		for _, node := range nodes {
			if slices.Contains(seqs, node.Seq) {
				held[node.EntryId] = node
			}
		}
	}
	return held, nil
}

// Up to count nodes the copy holds of the run, those nearest from in the direction asked, in seq order: older ones
// under from, newer ones over it. 0 for from is the run's newest end, and the first for newer.
func (self *sessionLocalCopy) window(logId Id, runId Id, from uint64, newer bool, count int) ([]*sessionCopyNode, error) {
	if !self.keeps() || count <= 0 {
		return nil, nil
	}
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, false)
	if run == nil || err != nil {
		return nil, err
	}
	defer run.fileLock.Unlock()
	segments := slices.Clone(run.segments)
	if !newer {
		// from the newest back, by the last seq each holds, so no file read later can hold a nearer node
		slices.SortStableFunc(segments, func(a *sessionCopySegment, b *sessionCopySegment) int { return cmp.Compare(b.last, a.last) })
	}
	within := map[uint64]*sessionCopyNode{}
	seqs := []uint64{}
	for _, segment := range segments {
		if newer && segment.last <= from || !newer && from != 0 && from <= segment.first {
			continue
		}
		if count <= len(seqs) {
			// the farthest kept: a file wholly past it holds nothing nearer
			if newer && seqs[count-1] < segment.first || !newer && segment.last < seqs[count-1] {
				break
			}
		}
		nodes, err := self.readSegmentWithLock(run, segment)
		if err != nil {
			return nil, err
		}
		for _, node := range nodes {
			if newer && node.Seq <= from || !newer && from != 0 && from <= node.Seq || within[node.Seq] != nil {
				continue
			}
			within[node.Seq] = node
			seqs = append(seqs, node.Seq)
		}
		slices.Sort(seqs)
		if !newer {
			slices.Reverse(seqs)
		}
		for count < len(seqs) {
			delete(within, seqs[len(seqs)-1])
			seqs = seqs[:len(seqs)-1]
		}
	}
	slices.Sort(seqs)
	window := make([]*sessionCopyNode, 0, len(seqs))
	for _, seq := range seqs {
		window = append(window, within[seq])
	}
	return window, nil
}

// Files a blob of the run: its place in its part, then its content.
func (self *sessionLocalCopy) putBlob(logId Id, runId Id, entryId Id, piece *sessionPiece) error {
	if !self.keeps() || self.settings.LocalCopyByteCount <= piece.Size {
		return nil
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, piece.content()); err != nil {
		return err
	}
	head := []byte{}
	head = append(head, piece.PartSha256[:]...)
	head = binary.BigEndian.AppendUint32(head, piece.Index)
	head = binary.BigEndian.AppendUint32(head, piece.Count)
	head = binary.BigEndian.AppendUint64(head, uint64(piece.Size))
	head = digest.Sum(head)
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, true)
	if err != nil {
		return err
	}
	err = func() error {
		defer run.fileLock.Unlock()
		if _, held := run.blobSizes[entryId]; held {
			return nil
		}
		if err := self.writeFile(run.key.blobName(entryId), bytes.NewReader(head), piece.content()); err != nil {
			return err
		}
		run.blobSizes[entryId] = int64(len(head)) + piece.Size
		run.byteCount.Add(int64(len(head)) + piece.Size)
		return nil
	}()
	if err != nil {
		return err
	}
	return self.trim(run)
}

// The bytes of a blob's file before its content.
const sessionCopyBlobHeadByteCount = sha256.Size + 4 + 4 + 8 + sha256.Size

// The blob's place and digest, and count bytes of its content from offset, fewer at its end. Nil where the copy does
// not hold it.
func (self *sessionLocalCopy) blobRange(logId Id, runId Id, entryId Id, offset int64, count int) (*sessionCopyBlob, []byte, error) {
	if !self.keeps() {
		return nil, nil, nil
	}
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, false)
	if run == nil || err != nil {
		return nil, nil, err
	}
	defer run.fileLock.Unlock()
	if _, held := run.blobSizes[entryId]; !held {
		return nil, nil, nil
	}
	blob, content, err := self.readBlobWithLock(run, entryId, offset, count)
	if errors.Is(err, ErrSidecarStoreLocked) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, self.removeBlobWithLock(run, entryId)
	}
	return blob, content, nil
}

// Writes a blob's whole content to writer as it reads it, nil where the copy does not hold it.
func (self *sessionLocalCopy) writeBlob(logId Id, runId Id, entryId Id, writer io.Writer) (*sessionCopyBlob, error) {
	if !self.keeps() {
		return nil, nil
	}
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, false)
	if run == nil || err != nil {
		return nil, err
	}
	defer run.fileLock.Unlock()
	if _, held := run.blobSizes[entryId]; !held {
		return nil, nil
	}
	blob, reader, err := self.openBlobWithLock(run, entryId)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if _, err := io.CopyN(writer, reader, blob.Size); err != nil {
		return nil, err
	}
	return blob, nil
}

// Opens a blob's file and reads what stands before its content.
func (self *sessionLocalCopy) openBlobWithLock(run *sessionCopyRun, entryId Id) (*sessionCopyBlob, io.ReadCloser, error) {
	reader, err := self.store.Open(run.key.blobName(entryId))
	if err != nil {
		return nil, nil, err
	}
	head := make([]byte, sessionCopyBlobHeadByteCount)
	if _, err := io.ReadFull(reader, head); err != nil {
		reader.Close()
		return nil, nil, err
	}
	blob := &sessionCopyBlob{PartSha256: [sha256.Size]byte(head[:sha256.Size])}
	rest := head[sha256.Size:]
	blob.Index, blob.Count = binary.BigEndian.Uint32(rest), binary.BigEndian.Uint32(rest[4:])
	blob.Size, blob.ContentSha256 = int64(binary.BigEndian.Uint64(rest[8:])), [sha256.Size]byte(rest[16:])
	return blob, reader, nil
}

// Reads a blob's file from its start to the end of the range.
func (self *sessionLocalCopy) readBlobWithLock(run *sessionCopyRun, entryId Id, offset int64, count int) (*sessionCopyBlob, []byte, error) {
	blob, reader, err := self.openBlobWithLock(run, entryId)
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	if offset < 0 || blob.Size < 0 {
		return nil, nil, errSessionLocalCopy
	}
	count = int(min(int64(count), max(0, blob.Size-offset)))
	if count <= 0 {
		return blob, []byte{}, nil
	}
	if _, err := io.CopyN(io.Discard, reader, offset); err != nil {
		return nil, nil, err
	}
	content := make([]byte, count)
	if _, err := io.ReadFull(reader, content); err != nil {
		return nil, nil, err
	}
	return blob, content, nil
}

// Takes one blob's file away.
func (self *sessionLocalCopy) removeBlobWithLock(run *sessionCopyRun, entryId Id) error {
	if err := self.store.Remove(run.key.blobName(entryId)); err != nil {
		return err
	}
	run.byteCount.Add(-run.blobSizes[entryId])
	delete(run.blobSizes, entryId)
	return nil
}

// The runs of a log the copy holds something of.
func (self *sessionLocalCopy) runIds(logId Id) ([]Id, error) {
	if !self.keeps() {
		return nil, nil
	}
	if err := self.ensureListed(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runIds := []Id{}
	for key := range self.runs {
		if key.logId == logId {
			runIds = append(runIds, key.runId)
		}
	}
	return runIds, nil
}

// Takes the erased entries' text out of the run's files: a node by its seq, a blob by its entry id.
func (self *sessionLocalCopy) erase(logId Id, runId Id, erased map[Id]uint64) error {
	if !self.keeps() || len(erased) == 0 {
		return nil
	}
	run, err := self.acquire(sessionCopyKey{logId: logId, runId: runId}, false)
	if run == nil || err != nil {
		return err
	}
	defer run.fileLock.Unlock()
	for entryId := range erased {
		if _, held := run.blobSizes[entryId]; held {
			if err := self.removeBlobWithLock(run, entryId); err != nil {
				return err
			}
		}
	}
	seqs := make([]uint64, 0, len(erased))
	for _, seq := range erased {
		seqs = append(seqs, seq)
	}
	for _, segment := range slices.Clone(run.segments) {
		if !slices.ContainsFunc(seqs, func(seq uint64) bool { return segment.first <= seq && seq <= segment.last }) {
			continue
		}
		nodes, err := self.readSegmentWithLock(run, segment)
		if err != nil {
			return err
		}
		kept := slices.DeleteFunc(slices.Clone(nodes), func(node *sessionCopyNode) bool {
			_, gone := erased[node.EntryId]
			return gone
		})
		if len(kept) == len(nodes) {
			continue
		}
		// the file goes before the one without the entries is written: a kill between costs a fetch, never keeps text
		if err := self.removeSegmentWithLock(run, segment); err != nil {
			return err
		}
		if 0 < len(kept) {
			if _, err := self.writeSegmentWithLock(run, kept); err != nil {
				return err
			}
		}
	}
	return nil
}

// Takes whole runs away, those used longest ago first, until the copy is within its bound. The run just written goes
// last: a run past the bound alone keeps nothing but what is written next.
func (self *sessionLocalCopy) trim(written *sessionCopyRun) error {
	for {
		oldest := func() *sessionCopyRun {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			byteCount := int64(0)
			var oldest *sessionCopyRun
			for _, run := range self.runs {
				byteCount += run.byteCount.Load()
				if run == written && 1 < len(self.runs) {
					continue
				}
				if oldest == nil || run.usedCount.Load() < oldest.usedCount.Load() ||
					run.usedCount.Load() == oldest.usedCount.Load() && run.key.runId.Cmp(oldest.key.runId) < 0 {
					oldest = run
				}
			}
			if byteCount <= self.settings.LocalCopyByteCount {
				return nil
			}
			return oldest
		}()
		if oldest == nil {
			return nil
		}
		if err := self.removeRun(oldest); err != nil {
			return err
		}
	}
}

// Takes a run's files away.
func (self *sessionLocalCopy) removeRun(run *sessionCopyRun) error {
	run.fileLock.Lock()
	defer run.fileLock.Unlock()
	if run.removed {
		return nil
	}
	entries, err := self.store.List(run.key.directory() + "/")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := self.store.Remove(entry.Name); err != nil {
			return err
		}
	}
	run.removed = true
	run.byteCount.Store(0)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runs[run.key] == run {
		delete(self.runs, run.key)
	}
	return nil
}
