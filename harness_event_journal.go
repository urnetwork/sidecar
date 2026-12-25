//go:build !ios_extension && !sidecar_http

// Bounded history of one stream of stamped Harness events. The daemon view uses it to replay events by cursor.

package sidecar

import "encoding/json"

// The sequence and encoded bytes of one retained event.
type harnessEventJournalEntry struct {
	seq  uint64
	json json.RawMessage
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
		self.byteCount -= int64(len(self.events[0].json))
		clear(self.events[:1])
		self.events = self.events[1:]
	}
	return true
}

// Replaces each retained event with what rewrite makes of it, or drops one it makes nothing of. The sequences stay, so a
// reader's cursor still stands. The bytes a reader already took are its own.
func (self *harnessEventJournal) rewrite(rewrite func(encoded json.RawMessage) json.RawMessage) {
	kept := make([]harnessEventJournalEntry, 0, len(self.events))
	self.byteCount = 0
	for _, event := range self.events {
		encoded := rewrite(event.json)
		if encoded == nil {
			continue
		}
		kept = append(kept, harnessEventJournalEntry{seq: event.seq, json: encoded})
		self.byteCount += int64(len(encoded))
	}
	self.events = kept
}

// The oldest cursor that every event since is still read from.
func (self *harnessEventJournal) keptAfter() uint64 {
	if len(self.events) > 0 {
		return max(self.base, self.events[0].seq-1)
	}
	return max(self.base, self.seq)
}

// Reads after the requested sequence, limited to one page with its first event always included. The caller reads
// the encoded bytes without changing them. Gap reports any history lost between the cursor and the retained suffix.
func (self *harnessEventJournal) read(after uint64, eventCount int, byteCount int) (events []json.RawMessage, next uint64, gap bool) {
	gap = after < self.keptAfter()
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
