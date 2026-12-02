//go:build !ios_extension && !sidecar_http

// The person's answer to an uncertain calendar write (DESIGN-COMPUTE §23.9's Receipts: "its card asks the person,
// whose answer, Applied, records it done, or Not applied, sends it once more under the same use, after the recheck and
// under the same precondition"; §23.11's uncertain and reconcile_required; AU3; MAILCAL-M13-07):
//
//	answer      CalendarComponent.Reconcile, the person's own act, confirmed on /dev/tty (ur calendar reconcile) or in
//	            an app's UI (SidecarCalendar.Reconcile): applied appends a done receipt, its answer applied; send runs
//	            the recheck and, where the destination is still the action's, sends the event once more under its
//	            receipt and the precondition the action names, a changed destination answering destination_changed
//	            with nothing written. Only an event whose latest receipt is uncertain takes an answer; one left sending
//	            whose read is due is read first, and takes the answer only where that leaves it uncertain
//	due         SettleDue, which a calendar tool's write runs first: each unresolved use on the link whose sending
//	            receipt's read is due is dispatched again, so a lost answer is settled without waiting for a restart
//	required    until the person answers, a calendar tool's write to that event, or an addition with its title,
//	            case folded, and its start on that calendar, answers reconcile_required (ReconcileWaits), read from
//	            the unresolved uses' receipts; so does one to an event still sending, but for the very addition that
//	            left it so, whose retry settles it
//
// The use's outcome stays as the ledger holds it until its next Lookup, a retry's or a restart's, which then finds
// every event final (the component's outcome row). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

var (
	// A reconcile that is not the person's own confirmed act.
	ErrCalendarReconcileUnconfirmed = errors.New("calendar: a reconcile is the person's own act, confirmed on /dev/tty or in an app")
	// No calendar write's use of that approval holds an uncertain event of that index.
	ErrCalendarReconcileNotUncertain = errors.New("calendar: no uncertain write of that approval and event waits for an answer")
)

// What the person answers of one uncertain event.
type CalendarReconcileArgs struct {
	ApprovalId Id
	// The event's index in the call as made, as its card names it.
	Index uint32
	// The person saw it written: recorded done. Otherwise it is sent once more.
	Applied bool
	// The person confirmed the answer on /dev/tty or in an app's UI. False is refused.
	Confirmed bool
}

// The use of approvalId's calendar write the ledger holds: its action as stored, its decisions and its key.
// ErrCalendarReconcileNotUncertain where it holds none.
func (self *CalendarComponent) reconcileUse(ledger *ApprovalLedger, approvalId Id) (*calendarUse, error) {
	state, err := ledger.State(approvalId)
	if err != nil {
		return nil, err
	}
	var request *StoredApprovalRequest
	if state.Request != nil {
		request, _ = ParseStoredApprovalRequest(state.Request)
	}
	for _, reserve := range state.Reserves {
		canonical := reserve.Canonical
		if len(canonical) == 0 && request != nil {
			canonical = request.Action.Bytes
		}
		stored, err := ParseStoredCanonicalAction(canonical)
		if err != nil || SidecarActionKind(stored.Action.GetKind()) != SidecarActionCalendarWrite {
			continue
		}
		spend := &ApprovalSpend{ApprovalId: approvalId, Action: canonical}
		kept, _ := approvalKeptDecisions(state)
		for _, decision := range kept {
			spend.Decisions = append(spend.Decisions, decision.stored)
		}
		return calendarUseOf(spend, canonical, reserve.EffectKey)
	}
	return nil, ErrCalendarReconcileNotUncertain
}

// The person's answer to an uncertain event (see the file header): its event's answer after it.
func (self *CalendarComponent) Reconcile(ctx context.Context, args *CalendarReconcileArgs) (*CalendarWriteAnswer, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrCalendarReconcileUnconfirmed
	}
	ledger, err := self.ledger()
	if err != nil {
		return nil, err
	}
	use, err := self.reconcileUse(ledger, args.ApprovalId)
	if err != nil {
		return nil, err
	}
	unlock := self.lockUse(use.actionId)
	defer unlock()
	receipts, err := self.useReceipts(ledger, use)
	if err != nil {
		return nil, err
	}
	receipt := receipts[args.Index]
	if receipt != nil && receipt.State == CalendarReceiptSending && !self.clock.Now().Before(self.readAt(receipt)) {
		// a read settles it, or leaves it for the person
		if receipts, err = self.dispatchWithUseLock(ctx, use); err != nil {
			return nil, err
		}
		receipt = receipts[args.Index]
	}
	if receipt == nil || receipt.State != CalendarReceiptUncertain {
		return nil, ErrCalendarReconcileNotUncertain
	}
	event := use.stored.Action.GetCalendarEvents()[args.Index]
	var answered *CalendarReceipt
	switch {
	case args.Applied:
		answered, err = self.result(ledger, use, args.Index, event, CalendarReceiptDone, "", nil, CalendarReceiptAnswerApplied)
	case !slices.Contains(use.selected, args.Index):
		// a later decision left it out: nothing of it goes again
		answered, err = self.result(ledger, use, args.Index, event, CalendarReceiptNotDone, CalendarCodeDeclined, nil, CalendarReceiptAnswerSend)
	default:
		var call *calendarDispatchCall
		var changed CalendarErrorCode
		call, changed, err = self.recheck(ctx, use)
		if err != nil {
			return nil, err
		}
		defer call.close()
		if changed != "" {
			answered, err = self.result(ledger, use, args.Index, event, CalendarReceiptNotDone, changed, nil, CalendarReceiptAnswerSend)
		} else {
			answered, _, err = self.send(ctx, ledger, use, args.Index, event, call, CalendarReceiptAnswerSend, false)
		}
	}
	if err != nil {
		return nil, err
	}
	return &CalendarWriteAnswer{Index: args.Index, State: string(answered.State), Code: answered.Code, Uid: answered.Uid,
		Revision: answered.Revision, Ref: answered.Ref}, nil
}

// The latest receipts of use's events.
func (self *CalendarComponent) useReceipts(ledger *ApprovalLedger, use *calendarUse) (map[uint32]*CalendarReceipt, error) {
	state, err := ledger.State(use.approvalId)
	if err != nil {
		return nil, err
	}
	return CalendarReceiptsOf(state, use.actionId[:], len(use.stored.Action.GetCalendarEvents()))
}

// Each unresolved use of a calendar write on the link repoId names, with its latest receipts. An approval's file that
// does not read is passed over, since nothing spends from it; a calendar write's receipt that does not read is an
// error, the rest found with it.
func (self *CalendarComponent) unresolvedUses(ledger *ApprovalLedger, repoId Id) ([]*calendarUse, []map[uint32]*CalendarReceipt, error) {
	unresolved, err := ledger.Unresolved()
	if err != nil {
		return nil, nil, err
	}
	uses, useReceipts, errs := []*calendarUse{}, []map[uint32]*CalendarReceipt{}, []error{}
	for _, item := range unresolved {
		if item.Err != nil || item.Reserve == nil {
			continue
		}
		use, err := self.reconcileUse(ledger, item.ApprovalId)
		if err != nil || !bytes.Equal(use.stored.Action.GetCalendarLink(), repoId.Bytes()) {
			continue
		}
		receipts, err := self.useReceipts(ledger, use)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		uses, useReceipts = append(uses, use), append(useReceipts, receipts)
	}
	return uses, useReceipts, errors.Join(errs...)
}

// Settles each unresolved use on the link repoId names whose sending receipt's read is due (see the file header's due
// row), and sends what it left within its time. What fails stays for a later call; its failure is logged without its
// values.
func (self *CalendarComponent) SettleDue(ctx context.Context, repoId Id) {
	ledger, err := self.ledger()
	if err != nil {
		return
	}
	// a use that does not read is left as it is: nothing is sent or settled on it
	uses, useReceipts, _ := self.unresolvedUses(ledger, repoId)
	for i, use := range uses {
		due := false
		for _, receipt := range useReceipts[i] {
			due = due || (receipt.State == CalendarReceiptSending && !self.clock.Now().Before(self.readAt(receipt)))
		}
		if !due || ctx.Err() != nil {
			continue
		}
		if _, _, err := self.dispatchUse(ctx, use); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[calendar]an earlier write stays unsettled: %s", calendarErrorOf(err).Code)
		}
	}
}

// What a write asks of the writes on its link that wait (CalendarReconcileWaits.Required): the event it writes, and for
// an addition its own UID, title and start.
type CalendarReconcileWaiting struct {
	Uid string
	// An addition's title and start; an empty title for a change or removal.
	Title string
	Start time.Time
}

// The writes on one link that wait on the person's answer, or are still sending, as one call reads them: see the file
// header's required row. The ledger is read once, so a call asks of each of its events at no further read.
type CalendarReconcileWaits struct {
	uses     []*calendarUse
	receipts []map[uint32]*CalendarReceipt
	err      error
}

// The writes on the link repoId names that wait.
func (self *CalendarComponent) ReconcileWaits(repoId Id) *CalendarReconcileWaits {
	waits := &CalendarReconcileWaits{}
	ledger, err := self.ledger()
	if err != nil {
		waits.err = err
		return waits
	}
	waits.uses, waits.receipts, waits.err = self.unresolvedUses(ledger, repoId)
	return waits
}

// Whether the write waiting names waits on the person's answer to an uncertain one, or on one still sending:
// reconcile_required until then. An addition's start is compared as an instant. An error where the ledger or a receipt
// does not read, which the caller takes as required, the closed reading. Nil waits on nothing.
func (self *CalendarReconcileWaits) Required(waiting *CalendarReconcileWaiting) (bool, error) {
	if self == nil {
		return false, nil
	}
	for i, use := range self.uses {
		for index, receipt := range self.receipts[i] {
			if receipt.State != CalendarReceiptUncertain && receipt.State != CalendarReceiptSending {
				continue
			}
			if receipt.Uid == waiting.Uid {
				if waiting.Title != "" && receipt.State == CalendarReceiptSending {
					// the very addition that left it: the same call again settles it through the gate
					continue
				}
				return true, nil
			}
			event := use.stored.Action.GetCalendarEvents()[index]
			if waiting.Title == "" || !strings.EqualFold(strings.TrimSpace(event.GetTitle()), strings.TrimSpace(waiting.Title)) {
				continue
			}
			if at, _, err := calendarToolTime(event.GetStart(), time.UTC); err == nil && at.Equal(waiting.Start) {
				return true, nil
			}
		}
	}
	return false, self.err
}

// The approval id and index of a reconcile as the person names them, for the daemon's and the sdk's params.
func calendarReconcileParams(approvalId string, index int64) (Id, uint32, error) {
	parsed, err := ParseId(approvalId)
	if err != nil || parsed == (Id{}) || index < 0 || 1<<32 <= index {
		return Id{}, 0, fmt.Errorf("%w: a reconcile names an approval id and an event's index", ErrCalendarReconcileNotUncertain)
	}
	return parsed, uint32(index), nil
}
