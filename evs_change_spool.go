// A push's checked changes on disk (owner decision 815's answer on a push's decoded changes: stream them): a seal
// checker that reads a push in parts a part at a time (evsSealChecker) writes each change's leaf and entry version
// there as its part checks, and section 6's slices, the source paths, joined as they come, each into a blob in the
// read's budget (BlobBudget), so a push of any number of changes holds no more than a chunk of each in memory. At the
// seal's end the source paths are checked there, as checkEvsSourcePathsSection checks them in memory: their hash, an
// item per change framed as EvsPayloadItems frames them, the whole framed before any item is judged, and each item
// held to its change. A reader then walks the changes back one at a time (each), each rebuilt from its leaf as the
// part's checks built it, with its source paths beside it, so a reader looking for one path never holds them all.
//
// A reader that takes changes in another order sorts them on disk the same way: a cards read learns a push's
// directory deltas the shallowest first (directory_evs.go's cards row), which evsChangeDepthSorter gives from sorted
// runs in blobs, as a drop's lists are sorted (evs_drop_listed.go), each change written as the spool writes it.
//
// On every leg. Not safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A spool's own failure to write or read what it holds: the store's, never the push's, which a reader answers as it
// is rather than as a refused push.
var errEvsChangeSpool = errors.New("evs: a push's changes on disk")

// errEvsChangeSpool beside err, nil for nil.
func evsChangeSpoolFailed(err error) error {
	if err == nil || errors.Is(err, errEvsChangeSpool) {
		return err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: %w: cut short", errEvsChangeSpool, ErrSidecarStoreFailed)
	}
	return fmt.Errorf("%w: %w", errEvsChangeSpool, err)
}

// A push's changes and source paths on disk, in their order: see the file header.
type evsChangeSpool struct {
	changes *BlobWriter
	sources *BlobWriter
	// section 6's length and SHA-256 as it came
	sourcesByteCount int64
	sourcesDigest    hash.Hash
	count            int
	// the writers sealed, once the seal's checks reach the source paths or a reader walks the changes
	changesBlob *Blob
	sourcesBlob *Blob
}

// A spool in store past budget.
func newEvsChangeSpool(store SidecarStore, budget *BlobBudget) *evsChangeSpool {
	return &evsChangeSpool{changes: NewBlobWriter(store, budget), sources: NewBlobWriter(store, budget), sourcesDigest: sha256.New()}
}

// Writes the next change (writeEvsSpooledChange).
func (self *evsChangeSpool) addChange(change *EvsCheckedChange) error {
	if err := writeEvsSpooledChange(self.changes, change); err != nil {
		return evsChangeSpoolFailed(err)
	}
	self.count += 1
	return nil
}

// Writes change as a spool holds it: its leaf and its entry version, nil for a removal's, each u32 length | bytes. An
// inline change, a one-part push's, has no leaf as listed: its message is written in the leaf's place, which reads
// back as the same change and token path (parseEvsChangeLeaf), where an empty leaf would read back as a change of no
// path, which a cards read's delta then teaches no name by (directory_evs.go).
func writeEvsSpooledChange(writer io.Writer, change *EvsCheckedChange) error {
	leaf := change.Leaf
	if leaf == nil {
		var err error
		if leaf, err = (proto.MarshalOptions{Deterministic: true}).Marshal(change.Change); err != nil {
			return err
		}
	}
	header := [4]byte{}
	for _, field := range [][]byte{leaf, change.EntryVersion} {
		binary.BigEndian.PutUint32(header[:], uint32(len(field)))
		if _, err := writer.Write(header[:]); err != nil {
			return err
		}
		if _, err := writer.Write(field); err != nil {
			return err
		}
	}
	return nil
}

// Writes the next slice of section 6, the source paths.
func (self *evsChangeSpool) addSources(slice []byte) error {
	if len(slice) == 0 {
		return nil
	}
	self.sourcesDigest.Write(slice)
	self.sourcesByteCount += int64(len(slice))
	_, err := self.sources.Write(slice)
	return evsChangeSpoolFailed(err)
}

// Seals the writers into their blobs, once.
func (self *evsChangeSpool) seal() error {
	if self.changesBlob != nil {
		return nil
	}
	changes, err := self.changes.Blob()
	if err != nil {
		return evsChangeSpoolFailed(err)
	}
	sources, err := self.sources.Blob()
	if err != nil {
		changes.Close()
		return evsChangeSpoolFailed(err)
	}
	self.changesBlob, self.sourcesBlob = changes, sources
	return nil
}

// Section 6's checks over the source paths spooled and the changes, as checkEvsSourcePathsSection runs them.
func (self *evsChangeSpool) checkSources(push *protocol.EvsPush) error {
	if err := self.seal(); err != nil {
		return err
	}
	if err := checkEvsHashedSectionDigest("the source paths", self.sourcesByteCount, self.sourcesDigest.Sum(nil), push.GetSourcePathsSha256()); err != nil {
		return err
	}
	if self.sourcesByteCount == 0 {
		return nil
	}
	// the whole section framed first, as EvsPayloadItems frames it before any item is judged
	framing := newEvsItemReader(self.sourcesBlob)
	defer framing.close()
	itemCount := 0
	for {
		_, more, err := framing.next(false)
		if err != nil {
			return err
		}
		if !more {
			break
		}
		itemCount += 1
	}
	if itemCount != self.count {
		return fmt.Errorf("%w: %d source path items for %d changes", ErrEvsPushInvalid, itemCount, self.count)
	}
	items := newEvsItemReader(self.sourcesBlob)
	defer items.close()
	changes := newEvsSpooledChanges(self.changesBlob)
	defer changes.close()
	for range itemCount {
		item, _, err := items.next(true)
		if err != nil {
			return err
		}
		change, err := changes.next()
		if err != nil {
			return err
		}
		if _, err := checkEvsSourcePathItem(push, item, change.TokenPath); err != nil {
			return err
		}
	}
	return nil
}

// Calls visit with each change in order, its source paths beside it, until visit answers an error, which this answers.
func (self *evsChangeSpool) each(visit func(change *EvsCheckedChange) error) error {
	if err := self.seal(); err != nil {
		return err
	}
	changes := newEvsSpooledChanges(self.changesBlob)
	defer changes.close()
	var items *evsItemReader
	if 0 < self.sourcesByteCount {
		items = newEvsItemReader(self.sourcesBlob)
		defer items.close()
	}
	for range self.count {
		change, err := changes.next()
		if err != nil {
			return err
		}
		if items != nil {
			item, _, err := items.next(true)
			if err != nil {
				return err
			}
			if change.SourcePaths, err = EvsPayloadItems(item); err != nil {
				return err
			}
		}
		if err := visit(change); err != nil {
			return err
		}
	}
	return nil
}

// Takes the spool's blobs away, sealed or not. Safe to call again.
func (self *evsChangeSpool) close() {
	if self == nil {
		return
	}
	self.changes.Abort()
	self.sources.Abort()
	if self.changesBlob != nil {
		self.changesBlob.Close()
		self.sourcesBlob.Close()
	}
}

// A spool's changes read back in order, each rebuilt from its leaf as a part's checks built it.
type evsSpooledChanges struct {
	reader *BlobReader
	// the bytes not read yet
	left int64
}

// The changes of blob from the first.
func newEvsSpooledChanges(blob *Blob) *evsSpooledChanges {
	return &evsSpooledChanges{reader: blob.Reader(), left: blob.Size()}
}

// Whether a change is left.
func (self *evsSpooledChanges) more() bool {
	return 0 < self.left
}

// The next change.
func (self *evsSpooledChanges) next() (*EvsCheckedChange, error) {
	fields := [2][]byte{}
	for i := range fields {
		header := [4]byte{}
		if _, err := io.ReadFull(self.reader, header[:]); err != nil {
			return nil, evsChangeSpoolFailed(err)
		}
		length := binary.BigEndian.Uint32(header[:])
		self.left -= int64(len(header)) + int64(length)
		if length == 0 {
			continue
		}
		fields[i] = make([]byte, length)
		if _, err := io.ReadFull(self.reader, fields[i]); err != nil {
			return nil, evsChangeSpoolFailed(err)
		}
	}
	change, tokenPath, err := parseEvsChangeLeaf(fields[0])
	if err != nil {
		// a leaf its part's checks parsed: the spool's, not the push's
		return nil, evsChangeSpoolFailed(err)
	}
	read := &EvsCheckedChange{Change: change, Leaf: fields[0], TokenPath: tokenPath, EntryVersion: fields[1]}
	// a write whose entry version the spool holds none of came elided: no entry version is empty
	read.Elided = read.WritesEntry() && len(read.EntryVersion) == 0
	return read, nil
}

// Gives the reader's buffer back.
func (self *evsSpooledChanges) close() {
	self.reader.Close()
}

// A section's items read one at a time from a blob, framed as EvsPayloadItems frames them, with its errors.
type evsItemReader struct {
	reader *BlobReader
	left   int64
}

// The items of blob from the first.
func newEvsItemReader(blob *Blob) *evsItemReader {
	return &evsItemReader{reader: blob.Reader(), left: blob.Size()}
}

// The next item, its bytes where read is set; false at the section's end.
func (self *evsItemReader) next(read bool) ([]byte, bool, error) {
	if self.left == 0 {
		return nil, false, nil
	}
	if self.left < 4 {
		return nil, false, fmt.Errorf("%w: an item's length cut short", ErrEvsPushInvalid)
	}
	header := [4]byte{}
	if _, err := io.ReadFull(self.reader, header[:]); err != nil {
		return nil, false, evsChangeSpoolFailed(err)
	}
	self.left -= 4
	length := int64(binary.BigEndian.Uint32(header[:]))
	if self.left < length {
		return nil, false, fmt.Errorf("%w: an item of %d bytes past its section", ErrEvsPushInvalid, length)
	}
	self.left -= length
	if !read {
		if _, err := self.reader.Seek(length, io.SeekCurrent); err != nil {
			return nil, false, evsChangeSpoolFailed(err)
		}
		return nil, true, nil
	}
	item := make([]byte, length)
	if _, err := io.ReadFull(self.reader, item); err != nil {
		return nil, false, evsChangeSpoolFailed(err)
	}
	return item, true, nil
}

// Gives the reader's buffer back.
func (self *evsItemReader) close() {
	self.reader.Close()
}

// A run's changes held before it is sorted and written, their bytes as the spool writes them: 256 KiB, which their
// buffer's growth may double. A merge reads evsChangeDepthMergeCount runs at once, each through a blob reader holding
// one chunk, with its next change, beside one writer.
const (
	evsChangeDepthRunByteCount = 256 * 1024
	evsChangeDepthMergeCount   = 8
)

// Changes sorted by depth on disk, the shallowest first and those of a depth in the order they came (see the file
// header): they gather as the spool writes them into a run until it fills, which is sorted stably by depth and written
// as a blob in the caller's budget; runs merge evsChangeDepthMergeCount at a time, each change of a depth taken from
// the earliest run that holds one, so the order stays stable, the last merge giving the changes to their reader rather
// than to a blob.
type evsChangeDepthSorter struct {
	store  SidecarStore
	budget *BlobBudget
	// the run: its changes' bytes and where each lies, with its depth
	run     bytes.Buffer
	records []evsChangeDepthRecord
	runs    []*Blob
	// the bytes a run takes before it is written, evsChangeDepthRunByteCount but where a test sets fewer
	runByteCount int
}

// Where one change of a run lies, and its depth.
type evsChangeDepthRecord struct {
	depth int
	start int
	end   int
}

// A sorter whose runs are blobs in store past budget.
func newEvsChangeDepthSorter(store SidecarStore, budget *BlobBudget) *evsChangeDepthSorter {
	return &evsChangeDepthSorter{store: store, budget: budget, runByteCount: evsChangeDepthRunByteCount}
}

// Takes one change, a run going to its blob once it fills.
func (self *evsChangeDepthSorter) add(change *EvsCheckedChange) error {
	start := self.run.Len()
	if err := writeEvsSpooledChange(&self.run, change); err != nil {
		return err
	}
	self.records = append(self.records, evsChangeDepthRecord{depth: len(change.TokenPath), start: start, end: self.run.Len()})
	if self.runByteCount <= self.run.Len() {
		return self.flush()
	}
	return nil
}

// Sorts the run stably by depth and writes it as the next blob.
func (self *evsChangeDepthSorter) flush() error {
	if len(self.records) == 0 {
		return nil
	}
	slices.SortStableFunc(self.records, func(a evsChangeDepthRecord, b evsChangeDepthRecord) int {
		return cmp.Compare(a.depth, b.depth)
	})
	held := self.run.Bytes()
	run, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
		for _, record := range self.records {
			if _, err := writer.Write(held[record.start:record.end]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return evsChangeSpoolFailed(err)
	}
	self.runs = append(self.runs, run)
	self.run.Reset()
	self.records = self.records[:0]
	return nil
}

// Calls visit with each change taken, the shallowest first, those of a depth in the order they came, until visit
// answers an error, which this answers. Its runs are gone after, whatever it answers.
func (self *evsChangeDepthSorter) each(visit func(change *EvsCheckedChange) error) error {
	defer self.close()
	if err := self.flush(); err != nil {
		return err
	}
	// the run's memory goes before the merges
	self.run = bytes.Buffer{}
	self.records = nil
	for evsChangeDepthMergeCount < len(self.runs) {
		merged := []*Blob{}
		for start := 0; start < len(self.runs); start += evsChangeDepthMergeCount {
			group := self.runs[start:min(len(self.runs), start+evsChangeDepthMergeCount)]
			if len(group) == 1 {
				merged = append(merged, group[0])
				continue
			}
			run, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
				return evsMergeChangeDepthRuns(group, func(change *EvsCheckedChange) error {
					return writeEvsSpooledChange(writer, change)
				})
			})
			if err != nil {
				// the runs this pass wrote go too; close takes those it read
				for _, written := range merged {
					written.Close()
				}
				return evsChangeSpoolFailed(err)
			}
			merged = append(merged, run)
			for _, done := range group {
				done.Close()
			}
		}
		self.runs = merged
	}
	return evsMergeChangeDepthRuns(self.runs, visit)
}

// Takes its runs away, and its run's memory. Safe to call again.
func (self *evsChangeDepthSorter) close() {
	for _, run := range self.runs {
		run.Close()
	}
	self.runs = nil
	self.run = bytes.Buffer{}
	self.records = nil
}

// Gives take the changes of runs, each sorted stably by depth, the shallowest first, one of a depth from the earliest
// run that holds one, until take answers an error, which this answers.
func evsMergeChangeDepthRuns(runs []*Blob, take func(change *EvsCheckedChange) error) error {
	readers := make([]*evsSpooledChanges, len(runs))
	defer func() {
		for _, reader := range readers {
			if reader != nil {
				reader.close()
			}
		}
	}()
	// each run's next change, nil once it has none
	nexts := make([]*EvsCheckedChange, len(runs))
	advance := func(i int) error {
		nexts[i] = nil
		if !readers[i].more() {
			return nil
		}
		next, err := readers[i].next()
		if err != nil {
			return err
		}
		nexts[i] = next
		return nil
	}
	for i, run := range runs {
		readers[i] = newEvsSpooledChanges(run)
		if err := advance(i); err != nil {
			return err
		}
	}
	for {
		first := -1
		for i, next := range nexts {
			if next != nil && (first < 0 || len(next.TokenPath) < len(nexts[first].TokenPath)) {
				first = i
			}
		}
		if first < 0 {
			return nil
		}
		if err := take(nexts[first]); err != nil {
			return err
		}
		if err := advance(first); err != nil {
			return err
		}
	}
}
