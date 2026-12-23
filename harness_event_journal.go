//go:build !ios_extension && !sidecar_http

// Bounded history of one stream of stamped Harness events. The daemon view uses it to replay events by cursor.

package sidecar

import "encoding/json"

// The sequence and encoded bytes of one retained event.
type harnessEventJournalEntry struct {
	seq  uint64
	json json.RawMessage
	// Among the events of every stream its owner keeps, 0 for an owner that keeps one.
	order uint64
}

// The retained suffix of a stream. The owner serializes reads and writes.
type harnessEventJournal struct {
	// The last sequence before the journal started, and the newest sequence observed.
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
	self.events = append(self.events, harnessEventJournalEntry{seq: seq, json: encoded})
	self.byteCount += int64(len(encoded))
	for len(self.events) > 0 && (eventCount < len(self.events) || byteCount < self.byteCount) {
		self.dropOldest()
	}
	return true
}

// Forgets the oldest event kept, which must be there.
func (self *harnessEventJournal) dropOldest() {
	self.byteCount -= int64(len(self.events[0].json))
	clear(self.events[:1])
	self.events = self.events[1:]
}

// Reads after the requested sequence, limited to one page with its first event always included. The caller reads
// the encoded bytes without changing them. Gap reports any history lost between the cursor and the retained suffix.
func (self *harnessEventJournal) read(after uint64, eventCount int, byteCount int) (events []json.RawMessage, next uint64, gap bool) {
	retainedAfter := self.seq
	if len(self.events) > 0 {
		retainedAfter = self.events[0].seq - 1
	}
	gap = after < max(self.base, retainedAfter)
	events, next = []json.RawMessage{}, after
	total := 0
	for _, event := range self.events {
		if event.seq <= after {
			continue
		}
		if len(events) > 0 && (eventCount <= len(events) || byteCount < total+len(event.json)) {
			break
		}
		events = append(events, event.json)
		total += len(event.json)
		next = event.seq
	}
	return events, next, gap
}
