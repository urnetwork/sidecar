// A format-2 record's tail (§11.8's batches and record rows, EVS-FORMAT.md's batches; R-EVS-20, D-EVS-36; EVS2-M10-06):
// a push's or a part's staged segments ride its record after its payload, outside every hash, as the request carried
// them, so evacuation writes each to seg/ only while its version is retained (§11.13's staged row); and a push's,
// part's or seal's purge list rides after them (push_purge.go). A record with neither keeps format 1's form. Every
// bound counts the tail: the list is marked when it would take the record past 1 MiB (plan-EVS2-small-readings#13).
//
// Not safe for concurrent use: it lives on its attempt.

package evsservice

import (
	"fmt"

	"github.com/urnetwork/sidecar"
)

// The tail of the record this attempt appends at step 6, its purge list computed once and kept for every rerun: a
// one-part push's candidates, or a seal's from its parts' (a part's is push_part.go's). nil for a format-1 record.
func (self *pushAttempt) recordTail() (*sidecar.EvsBatchRecordTail, error) {
	if !self.engine.format2Instance() || self.reads == nil || self.reads.view == nil || self.payload == nil {
		return nil, nil
	}
	if self.purge == nil {
		// a record that lists candidates carries its staged item too, empty when it stages nothing
		base := sidecar.EvsBatchRecordHeaderByteCount + len(self.batchRecord().Body) + 4 + len(self.staged)
		room := evsPurgeListRoom(base)
		if self.seal != nil && self.reseed == nil {
			self.purge = evsSealPurge(self.reads.view, self.seal.partLists, room)
		} else {
			// a one-part push's, or a re-seeded push in parts', whose part records carry no replaced list: over every
			// change the view holds (reseed_format2.go)
			self.purge = evsPushPurge(self.reads.view, room)
		}
		self.engine.countReplaced(self.purge)
	}
	return evsRecordTail(self.staged, self.purge)
}

// 400 INVALID, refusing nothing, for a record with its tail past the 1 MiB a batch holds (§11.8's batches), nil for one
// that fits. A statement, a payload or part, its receipts and its staged bytes each within their own bounds may pass it
// together. A client's builder leaves the record its room (evs_statement.go's buildOnePart and buildParts), so only
// another's request comes here. It is refused before its budget and its slots: an append that can never fit, answered
// 503 as a store out of reach is, would be sent again without end.
func (self *pushAttempt) refuseOversized(record *sidecar.EvsBatchRecord, tail *sidecar.EvsBatchRecordTail) *pushOutcome {
	if sidecar.EvsBatchRecordFits(record, tail) {
		return nil
	}
	return refusedOutcome(newEvsCheckRefusal(EvsCheckReasonInvalid, "a record past 1 MiB with its statement").Reply(self.pushId))
}

// A record's tail from its staged bytes and its purge list; nil when it carries neither.
func evsRecordTail(staged []byte, purge *pushPurge) (*sidecar.EvsBatchRecordTail, error) {
	tail := &sidecar.EvsBatchRecordTail{Staged: staged}
	if purge != nil && purge.list != nil {
		listBytes, err := sidecar.EncodeEvsPurgeList(purge.list)
		if err != nil {
			return nil, fmt.Errorf("evs: a purge list that does not encode: %w", err)
		}
		tail.PurgeList = listBytes
	}
	if tail.Empty() {
		return nil, nil
	}
	return tail, nil
}
