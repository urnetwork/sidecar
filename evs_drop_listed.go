//go:build !ios_extension

// A drop's lists on disk (§11.6's DROP sections; DESIGN-DETAILS 10.2.4 and 10.2.5; owner decision 815): one lineage's
// listed entry hashes, 32 B each, sorted by sorted runs in blobs (blob.go), as the mapper sorts its moves (QD-641), so
// no list holds more than a run, evsDropListRunByteCount, in memory however long it is: values gather into a run
// until it fills, which is sorted and written as a blob in the operation's budget; runs merge evsDropListMergeCount
// at a time, each read through a blob reader holding one chunk, until one merge writes the list itself, ascending,
// refusing a value listed twice and taking its count and listed_sha256 as it goes. A list is read back from the
// start, a value at a time, as section 10's bytes for its path (EvsDropListed.Open), and its blob goes with Close.
//
// On every leg but ios_extension. An evsDropListSorter is not safe for concurrent use; an EvsDropListed's reads are,
// until Close.

package sidecar

import (
	"bufio"
	"bytes"
	"container/heap"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
)

// A run's values held before it is sorted and written: 512 KiB. A merge reads evsDropListMergeCount runs at once, each
// through a blob reader holding one 64 KiB chunk, beside one writer.
const (
	evsDropListRunByteCount = 512 * 1024
	evsDropListMergeCount   = 8
)

// One lineage's listed entry hashes in a blob, ascending, each once. A nil one lists none.
type EvsDropListed struct {
	// the list, nil for a list of none, and where another list for its lineage goes (EvsDropLineage.Relist)
	blob   *Blob
	count  int
	store  SidecarStore
	budget *BlobBudget
	closed bool
}

// How many values it lists.
func (self *EvsDropListed) Count() int {
	if self == nil {
		return 0
	}
	return self.count
}

// The values from the first, ascending and joined: section 10's bytes for its path.
func (self *EvsDropListed) Open() (io.ReadCloser, error) {
	if self == nil || self.blob == nil {
		if self != nil && self.closed {
			return nil, ErrBlobClosed
		}
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if self.closed {
		return nil, ErrBlobClosed
	}
	return self.blob.Reader(), nil
}

// Every value, read whole into memory: for a caller that holds a short list, a test's above all.
func (self *EvsDropListed) Values() ([][]byte, error) {
	reader, err := self.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	values := [][]byte{}
	for {
		value := make([]byte, sha256.Size)
		if _, err := io.ReadFull(reader, value); errors.Is(err, io.EOF) {
			return values, nil
		} else if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
}

// Takes its blob away, after which it opens no more. Safe to call again.
func (self *EvsDropListed) Close() {
	if self == nil {
		return
	}
	if self.blob != nil {
		self.blob.Close()
	}
	self.closed = true
}

// Sorts listed values on disk: see the file header.
type evsDropListSorter struct {
	store  SidecarStore
	budget *BlobBudget
	// the values a run holds, evsDropListRunByteCount's worth but where a test sets fewer
	runValueCount int
	run           [][sha256.Size]byte
	runs          []*Blob
	added         int
}

// A sorter whose runs and list are blobs in store past budget.
func newEvsDropListSorter(store SidecarStore, budget *BlobBudget) *evsDropListSorter {
	return &evsDropListSorter{store: store, budget: budget, runValueCount: evsDropListRunByteCount / sha256.Size}
}

// How many values it took.
func (self *evsDropListSorter) count() int {
	return self.added
}

// Takes one value, a run going to its blob once it fills.
func (self *evsDropListSorter) add(value []byte) error {
	if len(value) != sha256.Size {
		return fmt.Errorf("%w: a listed value of %d bytes", ErrEvsDropList, len(value))
	}
	if self.run == nil {
		self.run = make([][sha256.Size]byte, 0, self.runValueCount)
	}
	self.run = append(self.run, [sha256.Size]byte(value))
	self.added += 1
	if len(self.run) == cap(self.run) {
		return self.flush()
	}
	return nil
}

// Sorts the values held and writes them as the next run.
func (self *evsDropListSorter) flush() error {
	if len(self.run) == 0 {
		return nil
	}
	slices.SortFunc(self.run, func(a [sha256.Size]byte, b [sha256.Size]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	run, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
		for i := range self.run {
			if _, err := writer.Write(self.run[i][:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	self.runs = append(self.runs, run)
	self.run = self.run[:0]
	return nil
}

// Takes every run away, as a list that failed leaves them.
func (self *evsDropListSorter) removeRuns() {
	for _, run := range self.runs {
		run.Close()
	}
	self.runs = nil
}

// The list, its runs merged into it, and its listed_sha256: ErrEvsDropList for a value listed twice, as
// EvsBuildDropLists refuses it. The runs are gone either way.
func (self *evsDropListSorter) finish() (*EvsDropListed, []byte, error) {
	defer self.removeRuns()
	if err := self.flush(); err != nil {
		return nil, nil, err
	}
	// the memory a run took goes before the merges
	self.run = nil
	for evsDropListMergeCount < len(self.runs) {
		merged := []*Blob{}
		for start := 0; start < len(self.runs); start += evsDropListMergeCount {
			group := self.runs[start:min(len(self.runs), start+evsDropListMergeCount)]
			if len(group) == 1 {
				merged = append(merged, group[0])
				continue
			}
			run, err := self.merge(group, nil)
			if err != nil {
				// the runs this pass wrote go too; the deferred removal takes those it read
				for _, written := range merged {
					written.Close()
				}
				return nil, nil, err
			}
			merged = append(merged, run)
			for _, done := range group {
				done.Close()
			}
		}
		self.runs = merged
	}
	listed := &EvsDropListed{store: self.store, budget: self.budget}
	digest := sha256.New()
	if len(self.runs) == 0 {
		return listed, digest.Sum(nil), nil
	}
	var previous [sha256.Size]byte
	list, err := self.merge(self.runs, func(value *[sha256.Size]byte) error {
		if 0 < listed.count && previous == *value {
			return fmt.Errorf("%w: a version listed twice", ErrEvsDropList)
		}
		previous = *value
		listed.count += 1
		digest.Write(value[:])
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	listed.blob = list
	return listed, digest.Sum(nil), nil
}

// One run being merged: its reader and its next value.
type evsDropListRun struct {
	reader *BlobReader
	next   [sha256.Size]byte
}

// Reads the run's next value, false at its end.
func (self *evsDropListRun) advance() (bool, error) {
	if _, err := io.ReadFull(self.reader, self.next[:]); errors.Is(err, io.EOF) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("%w: a drop list's run cut short: %w", ErrSidecarStoreFailed, err)
	}
	return true, nil
}

// The runs a merge reads, smallest next value first.
type evsDropListRunHeap []*evsDropListRun

// How many runs have a value left.
func (self evsDropListRunHeap) Len() int {
	return len(self)
}

// Whether run i's next value sorts before run j's.
func (self evsDropListRunHeap) Less(i int, j int) bool {
	return bytes.Compare(self[i].next[:], self[j].next[:]) < 0
}

// Swaps runs i and j.
func (self evsDropListRunHeap) Swap(i int, j int) {
	self[i], self[j] = self[j], self[i]
}

// Adds a run, as container/heap asks.
func (self *evsDropListRunHeap) Push(item any) {
	*self = append(*self, item.(*evsDropListRun))
}

// Takes the last run, as container/heap asks.
func (self *evsDropListRunHeap) Pop() any {
	old := *self
	item := old[len(old)-1]
	*self = old[:len(old)-1]
	return item
}

// Merges runs into one blob, ascending, each value seen by visit first, nil for none.
func (self *evsDropListSorter) merge(runs []*Blob, visit func(value *[sha256.Size]byte) error) (*Blob, error) {
	open := evsDropListRunHeap{}
	defer func() {
		for _, run := range open {
			run.reader.Close()
		}
	}()
	for _, blob := range runs {
		run := &evsDropListRun{reader: blob.Reader()}
		more, err := run.advance()
		if err != nil || !more {
			run.reader.Close()
			if err != nil {
				return nil, err
			}
			continue
		}
		open = append(open, run)
	}
	heap.Init(&open)
	return writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
		buffered := bufio.NewWriterSize(writer, 4*1024)
		for 0 < len(open) {
			run := open[0]
			if visit != nil {
				if err := visit(&run.next); err != nil {
					return err
				}
			}
			if _, err := buffered.Write(run.next[:]); err != nil {
				return err
			}
			more, err := run.advance()
			if err != nil {
				return err
			}
			if !more {
				heap.Pop(&open)
				run.reader.Close()
				continue
			}
			heap.Fix(&open, 0)
		}
		return buffered.Flush()
	})
}

// The lists of a DROP's lineages, in body order, joined as section 10 is: each lineage's list read from its start in
// turn, so the lists are never whole in memory (owner decision 815).
type evsDropListsReader struct {
	listed  []*EvsDropListed
	current io.ReadCloser
}

// The lists of listed, in order, from the start.
func newEvsDropListsReader(listed []*EvsDropListed) *evsDropListsReader {
	return &evsDropListsReader{listed: listed}
}

// Reads the next bytes of the lists.
func (self *evsDropListsReader) Read(p []byte) (int, error) {
	for {
		if self.current == nil {
			if len(self.listed) == 0 {
				return 0, io.EOF
			}
			reader, err := self.listed[0].Open()
			if err != nil {
				return 0, err
			}
			self.current, self.listed = reader, self.listed[1:]
		}
		n, err := self.current.Read(p)
		if errors.Is(err, io.EOF) {
			self.current.Close()
			self.current = nil
			if 0 < n {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

// Closes the list being read.
func (self *evsDropListsReader) Close() error {
	if self.current != nil {
		self.current.Close()
		self.current = nil
	}
	return nil
}
