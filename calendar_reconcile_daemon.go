//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's calendar reconcile method (DESIGN-COMPUTE §15.1's ur calendar reconcile, §23.9; D-CORE-13;
// MAILCAL-M13-07): what `ur calendar reconcile <approval-id> <event> --applied|--send` and a remote-mode app's
// Calendar().Reconcile call, on desktop legs only, on the call's network's Sidecar:
//
//	calendar.reconcile   a Confirm method: the person's answer to an uncertain event of a calendar write
//	                     (CalendarComponent.Reconcile), applied recorded done, or sent once more
//
// ur daemon registers it (cli/cmd_calendar_reconcile.go), refused to a caller with a harness process among its
// ancestors, since the answer is the person's; ur native-host relays none. A refusal is the reply
// {"refusal": {"code"}}: reconcile_required where no uncertain event of that approval and index waits, unconfirmed for
// a call not confirmed, naming no value. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The method's name.
const DaemonMethodCalendarReconcile = "calendar.reconcile"

// calendar.reconcile's params.
type DaemonCalendarReconcileParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId string `json:"approval_id"`
	Index      int64  `json:"index"`
	// The person saw the event written; otherwise it is sent once more.
	Applied bool `json:"applied,omitempty"`
}

// The daemon's calendar reconcile method (see the file header), unguarded: cli's guard refuses it under a harness.
func DaemonCalendarReconcileMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodCalendarReconcile,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarReconcileParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonCalendarParams)
				}
				approvalId, index, err := calendarReconcileParams(params.ApprovalId, params.Index)
				if err != nil {
					return &DaemonCalendarRefusalReply{Refusal: &DaemonCalendarRefusal{Code: string(CalendarCodeReconcileRequired)}}, nil
				}
				component, err := call.Sidecar.CalendarComponent()
				if err != nil {
					return nil, err
				}
				answer, err := component.Reconcile(ctx, &CalendarReconcileArgs{ApprovalId: approvalId, Index: index,
					Applied: params.Applied, Confirmed: call.Confirmed})
				switch {
				case errors.Is(err, ErrCalendarReconcileNotUncertain):
					return &DaemonCalendarRefusalReply{Refusal: &DaemonCalendarRefusal{Code: string(CalendarCodeReconcileRequired)}}, nil
				case errors.Is(err, ErrCalendarReconcileUnconfirmed):
					return &DaemonCalendarRefusalReply{Refusal: &DaemonCalendarRefusal{Code: "unconfirmed"}}, nil
				case err != nil:
					return nil, err
				}
				return answer, nil
			},
		},
	}
}
