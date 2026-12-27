//go:build !ios_extension && !sidecar_http

// Bounded history of one stream of stamped Harness events. The daemon view uses it to replay events by cursor.
//
// Consecutive deltas are one entry whose text grows (harness_event_queue.go), so keeping a delta costs that delta alone, a
// long answer does not push the events before it out, and a reader that stopped in the middle of the text is given the
// rest of it, joined.

package sidecar

import (
	"bytes"
	"encoding/json"
	"slices"
	"sort"
)

// One retained event's sequence and encoded bytes, or a run of deltas.
type harnessEventJournalEntry struct {
	// the first and last sequences it holds, one sequence but for a run
	first uint64
	seq   uint64
	json  json.RawMessage
	run   *harnessDeltaRun
	// its newest event's place among the events of every stream its owner keeps, 0 for an owner that keeps one
	order uint64
}

// The bytes the entry holds.
func (self *harnessEventJournalEntry) byteCount() int64 {
	if self.run != nil {
		return self.run.byteCount()
	}
	return int64(len(self.json))
}

// The retained suffix of a stream. The owner serializes reads and writes.
type harnessEventJournal struct {
	// The last sequence that is not kept, which was before the journal started or was dropped since, and the newest
	// observed. Between the two nothing is missing: a sequence that never came, such as one that another device kept to
	// itself, is no loss.
	base uint64
	seq  uint64
	// Oldest first.
	events    []harnessEventJournalEntry
	byteCount int64
}

// Takes ownership of encoded for a new sequence. Limits apply to the retained suffix.
func (self *harnessEventJournal) add(seq uint64, encoded []byte, eventCount int, byteCount int64) bool {
	if seq <= self.seq {
		return false
	}
	self.seq = seq
	self.append(harnessEventJournalEntry{first: seq, seq: seq, json: encoded}, eventCount, byteCount)
	return true
}

// Takes a run of one new delta, joining it to the newest entry where that is a run it continues within runByteCount.
func (self *harnessEventJournal) addDelta(run *harnessDeltaRun, runByteCount int, eventCount int, byteCount int64) bool {
	if run.first <= self.seq {
		return false
	}
	self.seq = run.last
	if n := len(self.events); 0 < n {
		last := &self.events[n-1]
		if last.run != nil && last.run.joins(run, runByteCount) {
			held := last.byteCount()
			last.run.join(run)
			last.seq = run.last
			self.byteCount += last.byteCount() - held
			self.trim(eventCount, byteCount)
			return true
		}
	}
	self.append(harnessEventJournalEntry{first: run.first, seq: run.last, run: run}, eventCount, byteCount)
	return true
}

// Appends entry and holds the suffix to its limits.
func (self *harnessEventJournal) append(entry harnessEventJournalEntry, eventCount int, byteCount int64) {
	self.events = append(self.events, entry)
	self.byteCount += entry.byteCount()
	self.trim(eventCount, byteCount)
}

// Drops the oldest entries past the limits, releasing what they held.
func (self *harnessEventJournal) trim(eventCount int, byteCount int64) {
	for len(self.events) > 0 && (eventCount < len(self.events) || byteCount < self.byteCount) {
		self.dropOldest()
	}
}

// Drops the oldest entry kept, which must be there, releasing what it held.
func (self *harnessEventJournal) dropOldest() {
	self.byteCount -= self.events[0].byteCount()
	self.base = max(self.base, self.events[0].seq)
	clear(self.events[:1])
	self.events = self.events[1:]
}

// Forgets the events through seq, which no reader is owed any more.
func (self *harnessEventJournal) dropTo(seq uint64) {
	count := 0
	for ; count < len(self.events) && self.events[count].seq <= seq; count++ {
		self.byteCount -= self.events[count].byteCount()
	}
	if count == 0 {
		return
	}
	self.base = max(self.base, seq)
	// in an array of its own, so what is dropped is not held by it
	self.events = append([]harnessEventJournalEntry{}, self.events[count:]...)
}

// One event a read found: its encoded bytes, or a delta to encode, its text the read's own copy.
type harnessEventJournalRead struct {
	json  json.RawMessage
	delta *harnessDeltaRun
}

// The bytes it holds.
func (self *harnessEventJournalRead) byteCount() int {
	if self.delta != nil {
		return int(self.delta.byteCount())
	}
	return len(self.json)
}

// Takes the oldest of reads within eventCount and byteCount, always one, and lets go of them there.
func harnessEventJournalTake(reads []harnessEventJournalRead, eventCount int, byteCount int) (taken []harnessEventJournalRead, rest []harnessEventJournalRead) {
	count, total := 0, 0
	for ; count < len(reads) && (count == 0 || count < eventCount && total+reads[count].byteCount() <= byteCount); count++ {
		total += reads[count].byteCount()
	}
	taken = slices.Clone(reads[:count])
	clear(reads[:count])
	return taken, reads[count:]
}

// Replaces each retained entry with what rewrite makes of its event, or drops one it makes nothing of. The sequences stay,
// so a reader's cursor still stands. The bytes a reader already took are its own.
func (self *harnessEventJournal) rewrite(rewrite func(encoded json.RawMessage) json.RawMessage) {
	kept := make([]harnessEventJournalEntry, 0, len(self.events))
	self.byteCount = 0
	for _, entry := range self.events {
		encoded := entry.json
		if entry.run != nil {
			// a delta always encodes: its members did when it came
			encoded, _ = entry.run.event().Json()
		}
		rewritten := rewrite(encoded)
		if rewritten == nil {
			continue
		}
		if entry.run == nil || !bytes.Equal(rewritten, encoded) {
			entry.json, entry.run = rewritten, nil
		}
		kept = append(kept, entry)
		self.byteCount += entry.byteCount()
	}
	self.events = kept
}

// Reads after the requested sequence, limited to one page with its first event always included. The caller reads
// the encoded bytes without changing them. Gap reports any history lost between the cursor and the retained suffix.
func (self *harnessEventJournal) read(after uint64, eventCount int, byteCount int) (events []json.RawMessage, next uint64, gap bool) {
	reads, next, gap := self.collect(after, eventCount, byteCount)
	return harnessEventJournalEncode(reads), next, gap
}

// The seq before the oldest event kept, from which on nothing is missing.
func (self *harnessEventJournal) oldestAfter() uint64 {
	return self.base
}

// Read's work under the owner's lock: joined text is copied and not yet encoded, so the lock is held no longer than that.
func (self *harnessEventJournal) collect(after uint64, eventCount int, byteCount int) (reads []harnessEventJournalRead, next uint64, gap bool) {
	gap = after < self.oldestAfter()
	next = after
	total := 0
	start := sort.Search(len(self.events), func(i int) bool { return after < self.events[i].seq })
	for i := start; i < len(self.events); i++ {
		event := &self.events[i]
		read := harnessEventJournalRead{json: event.json}
		if event.run != nil {
			read.delta = event.run.since(after)
		}
		size := read.byteCount()
		if len(reads) > 0 && (eventCount <= len(reads) || byteCount < total+size) {
			break
		}
		reads = append(reads, read)
		total += size
		next = event.seq
	}
	return reads, next, gap
}

// The events of reads as JSON, outside any lock.
func harnessEventJournalEncode(reads []harnessEventJournalRead) []json.RawMessage {
	events := make([]json.RawMessage, 0, len(reads))
	for _, read := range reads {
		encoded := read.json
		if read.delta != nil {
			// a delta always encodes: its members did when it came
			encoded, _ = read.delta.event().Json()
		}
		events = append(events, encoded)
	}
	return events
}
