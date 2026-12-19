//go:build !ios_extension && !sidecar_http

// Confirmation belongs to one checked delivery. A viewer, prompt or
// clock update alone must never acknowledge a first pass on restart.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// Kept on the private run branch, outside the model's conversation.
const harnessReviewEntry = "ur_first_pass_review"

// The current run and signer also come from the native journal envelope.
type harnessRecordedReview struct {
	Requested time.Time `json:"requested"`
	Delivered time.Time `json:"delivered"`
	Revision  uint64    `json:"revision"`
}

// A clock transition alone is insufficient. The native result must also
// have been persisted for this exact delivery.
func (self *harnessAgent) reviewableWithLock(review harnessRecordedReview) bool {
	state := &self.deadline
	clock := state.current
	if state.reviewed || clock.FirstReady.IsZero() || review.Revision != clock.Revision ||
		!review.Requested.Equal(clock.Requested) || !review.Delivered.Equal(clock.FirstReady) {
		return false
	}
	for _, result := range self.delivery.results {
		if result.Index == 0 && result.Stage == "delivered" && result.Checks == "passed" && result.At.Equal(review.Delivered) {
			return true
		}
	}
	return false
}

// Serialize with the delivery and clock journal. A failed append can
// be retried and an old prompt cannot consume a new prompt's review.
func (self *harnessAgent) recordFirstReview(ctx context.Context, revision uint64) (*HarnessDeadline, error) {
	state := &self.deadline
	state.writeLock.Lock()
	defer state.writeLock.Unlock()
	state.lock.Lock()
	reading := state.current
	review := harnessRecordedReview{Requested: reading.Requested, Delivered: reading.FirstReady, Revision: reading.Revision}
	ready := len(state.pending) == 0 && (revision == 0 || revision == reading.Revision) && self.reviewableWithLock(review)
	state.lock.Unlock()
	if !ready {
		return nil, errors.New("no delivered first pass awaiting review")
	}
	data, err := json.Marshal(review)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessReviewEntry, data)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return nil, err
	}
	state.lock.Lock()
	defer state.lock.Unlock()
	if !state.current.Requested.Equal(review.Requested) || !state.current.FirstReady.Equal(review.Delivered) {
		return nil, errors.New("the first pass changed during review")
	}
	state.reviewed = true
	return &reading, nil
}

// Restore only the native confirmation in its original journal order.
func (self *harnessAgent) restoreFirstReview(node *HarnessJournalNode) error {
	var review harnessRecordedReview
	if node.Untrusted || node.untrustedAccounting || json.Unmarshal(node.Entry.Field("data"), &review) != nil || !self.reviewableWithLock(review) {
		return ErrHarnessReopenUnread
	}
	self.deadline.reviewed = true
	return nil
}
