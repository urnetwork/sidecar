//go:build !ios_extension && !sidecar_http

// The person's answer to an uncertain calendar write (DESIGN-COMPUTE §23.9's Receipts: "its card asks the person,
// whose answer, Applied, records it done, or Not applied, sends it once more under the same use, after the recheck and
// under the same precondition"; §23.11's uncertain and reconcile_required; AU3; MAILCAL-M13-07):
//
//	answer      CalendarComponent.Reconcile, the person's own act, confirmed on /dev/tty (ur calendar reconcile) or in
//	            an app's UI (SidecarCalendar.Reconcile): applied appends a done receipt, its answer applied; send runs
//	            the recheck and, where the destination is still the action's, sends the event once more under its
//	            receipt and the precondition the action names, a changed destination answering destination_changed
//	            with nothing written. Only an event whose latest receipt is uncertain takes an answer
//	required    until the person answers, a calendar tool's write to that event, or an addition with its title,
//	            case folded, and its start on that calendar, answers reconcile_required (ReconcileRequired), read
//	            from the unresolved uses' receipts
//
// The use's outcome stays as the ledger holds it until its next Lookup, a retry's or a restart's, which then finds
// every event final (the component's outcome row). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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
	state, err := ledger.State(use.approvalId)
	if err != nil {
		return nil, err
	}
	receipts, err := CalendarReceiptsOf(state, use.actionId[:])
	if err != nil {
		return nil, err
	}
	receipt := receipts[args.Index]
	if receipt == nil || receipt.State != CalendarReceiptUncertain {
		return nil, ErrCalendarReconcileNotUncertain
	}
	event := use.stored.Action.GetCalendarEvents()[args.Index]
	var answered *CalendarReceipt
	if args.Applied {
		answered, err = self.result(ledger, use, args.Index, event, CalendarReceiptDone, "", nil, CalendarReceiptAnswerApplied)
	} else {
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
			answered, err = self.send(ctx, ledger, use, args.Index, event, call, CalendarReceiptAnswerSend)
		}
	}
	if err != nil {
		return nil, err
	}
	return &CalendarWriteAnswer{Index: args.Index, State: string(answered.State), Code: answered.Code, Uid: answered.Uid,
		Revision: answered.Revision, Ref: answered.Ref}, nil
}

// Whether a write to uid, or an addition with title and start, on the link repoId names waits on the person's answer
// to an uncertain write (see the file header's required row): reconcile_required until they answer. start is the
// event's start as field 53 writes it, compared as an instant.
func (self *CalendarComponent) ReconcileRequired(ctx context.Context, repoId Id, uid string, title string, start time.Time) (bool, error) {
	ledger, err := self.ledger()
	if err != nil {
		return false, err
	}
	unresolved, err := ledger.Unresolved()
	if err != nil {
		return false, err
	}
	for _, item := range unresolved {
		if item.Err != nil || item.Reserve == nil {
			continue
		}
		use, err := self.reconcileUse(ledger, item.ApprovalId)
		if err != nil || !bytes.Equal(use.stored.Action.GetCalendarLink(), repoId.Bytes()) {
			continue
		}
		state, err := ledger.State(item.ApprovalId)
		if err != nil {
			return false, err
		}
		receipts, err := CalendarReceiptsOf(state, use.actionId[:])
		if err != nil {
			return false, err
		}
		for index, receipt := range receipts {
			if receipt.State != CalendarReceiptUncertain {
				continue
			}
			if uid != "" && receipt.Uid == uid {
				return true, nil
			}
			event := use.stored.Action.GetCalendarEvents()[index]
			if title == "" || !strings.EqualFold(strings.TrimSpace(event.GetTitle()), strings.TrimSpace(title)) {
				continue
			}
			if at, _, err := calendarToolTime(event.GetStart(), time.UTC); err == nil && at.Equal(start) {
				return true, nil
			}
		}
	}
	return false, nil
}

// The approval id and index of a reconcile as the person names them, for the daemon's and the sdk's params.
func calendarReconcileParams(approvalId string, index int64) (Id, uint32, error) {
	parsed, err := ParseId(approvalId)
	if err != nil || parsed == (Id{}) || index < 0 || 1<<32 <= index {
		return Id{}, 0, fmt.Errorf("%w: a reconcile names an approval id and an event's index", ErrCalendarReconcileNotUncertain)
	}
	return parsed, uint32(index), nil
}
