//go:build !sidecar_http && !ios_extension

// What an unfinished takeout has written, in this device's sealed store, so that it goes on where it stopped, also after
// the process ended, and so that nothing stays in it that the network no longer holds.
//
//	entry     one thing: its key, its name in the copy, its stamp, its size and, in archives, which one it is in
//	batch     entries that follow each other, a file of the store. It is written before its things are, each of them not
//	          done, and once more when they stand. A kill between the two leaves things that no later run trusts: it
//	          takes them away and copies them again
//	run       the batches of one walk, in order. A walk that was cut covers the keys up to its last batch, and the run
//	          before it stands for those behind it. read answers the two as one list
//
// Nothing is held but one batch of each run read. Not safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// One thing that a copy has, or was about to write.
type takeoutEntry struct {
	Key      string `json:"k"`
	Name     string `json:"n"`
	Original string `json:"o,omitempty"`
	Stamp    string `json:"s,omitempty"`
	Erased   string `json:"e,omitempty"`
	// what it is in the copy, and what it was expected to be, which the progress counts
	ByteCount     int64 `json:"b,omitempty"`
	WantByteCount int64 `json:"w,omitempty"`
	TimeMillis    int64 `json:"t,omitempty"`
	// the archive it is in, from 1
	Archive int  `json:"a,omitempty"`
	Done    bool `json:"d,omitempty"`
	// it couldn't be read, and why: it isn't in the copy
	Unread string `json:"u,omitempty"`
	// what was left out of it
	Note string `json:"x,omitempty"`
	// takeoutItem's aside and holds
	Aside bool  `json:"i,omitempty"`
	Holds int64 `json:"h,omitempty"`
	Table bool  `json:"l,omitempty"`
}

// The directory of the runs in the takeout's store.
const takeoutJournalDirectory = "journal"

// The journal of one copy.
type takeoutJournal struct {
	store SidecarStore
}

// The journal of unfinished takeouts, in its own directory of the sealed store.
func newTakeoutJournal(store SidecarStore) (*takeoutJournal, error) {
	directory, err := store.Directory(takeoutJournalDirectory, "")
	if err != nil {
		return nil, err
	}
	return &takeoutJournal{store: directory}, nil
}

// The name of one batch of a run's entries.
func takeoutBatchName(run int, batch int) string {
	return fmt.Sprintf("%08d/%08d", run, batch)
}

// The runs there are, oldest first, each with how many batches it has.
func (self *takeoutJournal) runs() ([]int, map[int]int, error) {
	files, err := self.store.List("")
	if err != nil {
		return nil, nil, err
	}
	counts := map[int]int{}
	for _, file := range files {
		runText, batchText, _ := strings.Cut(file.Name, "/")
		run, runErr := strconv.Atoi(runText)
		batch, batchErr := strconv.Atoi(batchText)
		if runErr != nil || batchErr != nil {
			continue
		}
		counts[run] = max(counts[run], batch+1)
	}
	runs := []int{}
	for run := range counts {
		runs = append(runs, run)
	}
	slices.Sort(runs)
	return runs, counts, nil
}

// Removes the runs that remove says.
func (self *takeoutJournal) remove(remove func(run int) bool) error {
	runs, counts, err := self.runs()
	if err != nil {
		return err
	}
	for _, run := range runs {
		if !remove(run) {
			continue
		}
		// from the end, so that what a kill leaves is a run that was cut
		for batch := counts[run] - 1; 0 <= batch; batch -= 1 {
			if err := self.store.Remove(takeoutBatchName(run, batch)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Saves a batch of entries of what was written into the copy.
func (self *takeoutJournal) writeBatch(run int, batch int, entries []*takeoutEntry) error {
	writer, err := self.store.Create(takeoutBatchName(run, batch))
	if err != nil {
		return err
	}
	defer writer.Close()
	encoder := json.NewEncoder(writer)
	for _, entry := range entries {
		if err := encoder.Encode(entry); err != nil {
			return err
		}
	}
	return writer.Commit()
}

// Reads a batch back, nil where there is none.
func (self *takeoutJournal) readBatch(run int, batch int) ([]*takeoutEntry, error) {
	reader, err := self.store.Open(takeoutBatchName(run, batch))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	entries := []*takeoutEntry{}
	decoder := json.NewDecoder(reader)
	for {
		entry := &takeoutEntry{}
		if err := decoder.Decode(entry); err == io.EOF {
			return entries, nil
		} else if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
}

// A run being written.
type takeoutJournalWriter struct {
	journal *takeoutJournal
	run     int
	batch   int
	pending []*takeoutEntry
}

// How many entries a batch has where nothing else ends it.
const takeoutBatchCount = 128

// A run after every other, and after the one numbered after.
func (self *takeoutJournal) begin(after int) (*takeoutJournalWriter, error) {
	runs, _, err := self.runs()
	if err != nil {
		return nil, err
	}
	run := after + 1
	if 0 < len(runs) {
		run = max(run, runs[len(runs)-1]+1)
	}
	return &takeoutJournalWriter{journal: self, run: run}, nil
}

// Adds an entry that stands, written with others of its kind.
func (self *takeoutJournalWriter) keep(entry *takeoutEntry) error {
	self.pending = append(self.pending, entry)
	if len(self.pending) < takeoutBatchCount {
		return nil
	}
	return self.flush()
}

// Writes what keep holds.
func (self *takeoutJournalWriter) flush() error {
	if len(self.pending) == 0 {
		return nil
	}
	err := self.journal.writeBatch(self.run, self.batch, self.pending)
	if err == nil {
		self.batch += 1
		self.pending = nil
	}
	return err
}

// Writes entries as the next batch, before their things are written. settle writes the batch again, as things stand then.
func (self *takeoutJournalWriter) plan(entries []*takeoutEntry) (settle func(entries []*takeoutEntry) error, err error) {
	if err := self.flush(); err != nil {
		return nil, err
	}
	batch := self.batch
	if err := self.journal.writeBatch(self.run, batch, entries); err != nil {
		return nil, err
	}
	self.batch += 1
	return func(entries []*takeoutEntry) error { return self.journal.writeBatch(self.run, batch, entries) }, nil
}

// Reads the runs given, newest first, as one list: see the file header's run row.
type takeoutJournalReader struct {
	journal *takeoutJournal
	runs    []int
	counts  map[int]int

	batch   int
	entries []*takeoutEntry
	last    string
	started bool
	held    *takeoutEntry
}

// Everything that stands in the runs there are now, in only alone where it isn't 0.
func (self *takeoutJournal) read(only int) (*takeoutJournalReader, error) {
	runs, counts, err := self.runs()
	if err != nil {
		return nil, err
	}
	if 0 < only {
		runs = slices.DeleteFunc(runs, func(run int) bool { return run != only })
	}
	slices.Reverse(runs)
	return &takeoutJournalReader{journal: self, runs: runs, counts: counts}, nil
}

// The next entry by key, nil at the end.
func (self *takeoutJournalReader) next() (*takeoutEntry, error) {
	if self.held != nil {
		entry := self.held
		self.held = nil
		return entry, nil
	}
	for {
		for 0 < len(self.entries) {
			entry := self.entries[0]
			self.entries = self.entries[1:]
			if self.started && entry.Key <= self.last {
				// a newer run has said what stands there
				continue
			}
			self.last, self.started = entry.Key, true
			return entry, nil
		}
		if len(self.runs) == 0 {
			return nil, nil
		}
		if self.counts[self.runs[0]] <= self.batch {
			self.runs, self.batch = self.runs[1:], 0
			continue
		}
		entries, err := self.journal.readBatch(self.runs[0], self.batch)
		if err != nil {
			return nil, err
		}
		self.batch += 1
		self.entries = entries
	}
}

// The next entry whose key is at most key, nil for none: the one behind it stays for the next call.
func (self *takeoutJournalReader) nextUpTo(key string) (*takeoutEntry, error) {
	entry, err := self.next()
	if err != nil || entry == nil {
		return nil, err
	}
	if key < entry.Key {
		self.held = entry
		return nil, nil
	}
	return entry, nil
}
