//go:build !ios_extension && !sidecar_http

// Kind 25's receipts (DESIGN-COMPUTE §23.9's Receipts; R-MAILCAL-6, D-MAILCAL-11, D-MCP-11, AU3, AU4; MAILCAL-M13-07):
// each selected event of a calendar write's use, by its index in the call as made, gets a CalendarReceipt in the
// approval ledger, a row of its own kind beside §16.6's, sealed JSON as every ledger row is, which the ledger keeps and
// reads back whole though it does not know the kind (record_ledger.go):
//
//	{"row":"calendar_receipt","body":{"action_id","index","operation","uid","occurrence","expected","state",
//	                                  "code","revision","ref","answer","millis"}}
//
//	sending    appended and fsynced before the event's request leaves; a timeout, a broken connection or a 5xx leaves it
//	           so, to be settled by a read (calendar_component.go's settle)
//	done       with the revision written and the resource's reference, its href relative to the collection (QD-1235)
//	not_done   nothing written for it: the provider refused it (code), its destination changed at dispatch
//	           (destination_changed), or the use expired before it was sent (no code)
//	conflict   the event was not at the revision the action names, or an addition's UID stood already
//	uncertain  a read could not settle a sending one: nothing more is sent for it until the person answers
//	           (CalendarReconcile), whose answer rides in answer: applied, recorded done, or send, sent once more
//
// An index the decision left out gets no receipt and is never sent. A receipt is never edited or removed: a later one
// of the same index supersedes it, so the latest stands. No receipt holds a link's address, user name or secret, and a
// href is relative to the collection (§23.11, QD-1235). Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// The ledger row kind of a calendar write's receipt: an identifier of the format.
const ApprovalLedgerCalendarReceipt ApprovalLedgerRowKind = "calendar_receipt"

// What one event's receipt says of its write (§23.9).
type CalendarReceiptState string

const (
	CalendarReceiptSending   CalendarReceiptState = "sending"
	CalendarReceiptDone      CalendarReceiptState = "done"
	CalendarReceiptNotDone   CalendarReceiptState = "not_done"
	CalendarReceiptConflict  CalendarReceiptState = "conflict"
	CalendarReceiptUncertain CalendarReceiptState = "uncertain"
)

// The person's answers to an uncertain event (§23.9, §23.11's Applied and Not applied): identifiers.
const (
	CalendarReceiptAnswerApplied = "applied"
	CalendarReceiptAnswerSend    = "send"
)

// Whether a receipt of state settles its event for good: done, not_done and conflict.
func (self CalendarReceiptState) final() bool {
	return self == CalendarReceiptDone || self == CalendarReceiptNotDone || self == CalendarReceiptConflict
}

// Whether state is one this build writes.
func (self CalendarReceiptState) valid() bool {
	return self.final() || self == CalendarReceiptSending || self == CalendarReceiptUncertain
}

// One event's receipt (see the file header).
type CalendarReceipt struct {
	// §16.6's action_id of the use's CanonicalAction, 32 bytes.
	ActionId []byte `json:"action_id"`
	// The event's index in the call as made.
	Index uint32 `json:"index"`
	// field 53's operation: 1 add, 2 change, 3 remove.
	Operation uint32 `json:"operation"`
	Uid       string `json:"uid"`
	// An occurrence's start, as field 53 names it; empty for the whole event.
	Occurrence string `json:"occurrence,omitempty"`
	// The revision a change or removal expects.
	Expected string               `json:"expected,omitempty"`
	State    CalendarReceiptState `json:"state"`
	// A not_done's reason, §23.11's code; empty for none.
	Code CalendarErrorCode `json:"code,omitempty"`
	// A done's revision written and resource reference, relative to the collection.
	Revision string `json:"revision,omitempty"`
	Ref      string `json:"ref,omitempty"`
	// The person's answer that made it, applied or send; empty for the daemon's own.
	Answer string `json:"answer,omitempty"`
	Millis int64  `json:"millis"`
}

// See ApprovalLedgerRowBody.
func (self *CalendarReceipt) ApprovalLedgerRowKind() ApprovalLedgerRowKind {
	return ApprovalLedgerCalendarReceipt
}

// Whether the receipt holds to the format: a 32-byte action id, an operation field 53 names, a uid and a state.
func (self *CalendarReceipt) check() error {
	switch {
	case len(self.ActionId) != recordHashByteCount:
		return fmt.Errorf("%w: a calendar receipt's action id of %d bytes", errApprovalLedgerRow, len(self.ActionId))
	case self.Operation < approvalComputeEventOperationAdd || approvalComputeEventOperationRemove < self.Operation:
		return fmt.Errorf("%w: a calendar receipt's operation %d", errApprovalLedgerRow, self.Operation)
	case self.Uid == "":
		return fmt.Errorf("%w: a calendar receipt naming no uid", errApprovalLedgerRow)
	case !self.State.valid():
		return fmt.Errorf("%w: a calendar receipt's state %q", errApprovalLedgerRow, self.State)
	}
	return nil
}

// The latest receipt of each index of actionId's use, whose action holds eventCount events, from state's rows in the
// order they landed. A receipt row that does not hold to the format, or of an index past the events, fails the read, so
// nothing is sent or settled on it.
func CalendarReceiptsOf(state *ApprovalLedgerState, actionId []byte, eventCount int) (map[uint32]*CalendarReceipt, error) {
	receipts := map[uint32]*CalendarReceipt{}
	if state == nil {
		return receipts, nil
	}
	for _, row := range state.Rows {
		if row.Kind != ApprovalLedgerCalendarReceipt {
			continue
		}
		receipt := &CalendarReceipt{}
		if err := json.Unmarshal(row.Body, receipt); err != nil {
			return nil, fmt.Errorf("%w: a calendar receipt: %v", errApprovalLedgerRow, err)
		}
		if err := receipt.check(); err != nil {
			return nil, err
		}
		if !bytes.Equal(receipt.ActionId, actionId) {
			continue
		}
		if eventCount <= int(receipt.Index) {
			return nil, fmt.Errorf("%w: a calendar receipt's event %d of %d", errApprovalLedgerRow,
				calendarEventNumber(receipt.Index), eventCount)
		}
		receipts[receipt.Index] = receipt
	}
	return receipts, nil
}
