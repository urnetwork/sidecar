// ur calendar reconcile (DESIGN-COMPUTE §15.1, §23.9; MAILCAL-M13-07): the person's answer to a calendar write its
// provider could not settle after a lost answer, over the daemon's Confirm method calendar.reconcile (the root's
// calendar_reconcile_daemon.go):
//
//	ur calendar reconcile <approval-id> <event> --applied   the event was written: recorded done
//	ur calendar reconcile <approval-id> <event> --send      it was not: sent once more under the same approval, after
//	                                                        the destination's recheck and under the same precondition
//
// <event> is the event's number in the approval, counted from 1 as ur approve prints it. Either is asked on /dev/tty
// first, so with no terminal nothing is answered, and the daemon refuses the method to a caller with a harness process
// among its ancestors: the answer is the person's, never an agent's. Every string the daemon answers reaches the
// terminal through HarnessSanitizeLine.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	// Neither or both of --applied and --send, or an event that is no number.
	errUrCalendarReconcileArgs = errors.New("ur calendar reconcile takes an approval id, an event's number and one of --applied or --send")
	// The person answered other than yes.
	errUrCalendarNotReconciled = errors.New("not answered: the event stays uncertain")
)

// The reconcile method, guarded as the link methods are: refused under a harness.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urCalendarReconcileMethods)
}

// calendar.reconcile over target, where it hosts Sidecars, refused under a harness before its handler runs.
func urCalendarReconcileMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	methods := []*sidecar.DaemonMethod{}
	for _, method := range sidecar.DaemonCalendarReconcileMethods() {
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urCalendarUnderHarness(ctx, call) {
				return nil, errUrCalendarUnderHarness
			}
			return handler(ctx, call)
		}
		methods = append(methods, &copied)
	}
	return methods
}

// ur calendar reconcile: the person's yes on /dev/tty, then the Confirm method.
func runUrCalendarReconcile(ctx context.Context, cli *urCli, options docopt.Opts) error {
	applied, send := urOptionBool(options, "--applied"), urOptionBool(options, "--send")
	number, err := strconv.ParseInt(urOptionString(options, "<event>"), 10, 64)
	if applied == send || err != nil || number < 0 {
		return errUrCalendarReconcileArgs
	}
	if number == 0 {
		return errUrEventNumberZero
	}
	approvalId := urOptionString(options, "<approval-id>")
	if _, err := sidecar.ParseId(approvalId); err != nil {
		return errUrCalendarReconcileArgs
	}
	question := fmt.Sprintf("Event %d of approval %s: record it as written, as you saw it in your calendar?", number,
		sidecar.HarnessSanitizeLine(approvalId))
	if send {
		question = fmt.Sprintf("Event %d of approval %s: send it once more, as it was approved? Its attendees may be mailed again if it was in fact written.",
			number, sidecar.HarnessSanitizeLine(approvalId))
	}
	yes, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errUrCalendarNotReconciled
	}
	params := &sidecar.DaemonCalendarReconcileParams{Network: urOptionString(options, "--network"), ApprovalId: approvalId,
		Index: number - 1, Applied: applied}
	var answer json.RawMessage
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodCalendarReconcile, params, true, &answer); err != nil {
		return err
	}
	refusal := &sidecar.DaemonCalendarRefusalReply{}
	if json.Unmarshal(answer, refusal) == nil && refusal.Refusal != nil && refusal.Refusal.Code != "" {
		return fmt.Errorf("not answered: %s", sidecar.HarnessSanitizeLine(refusal.Refusal.Code))
	}
	written := &sidecar.CalendarWriteAnswer{}
	if err := json.Unmarshal(answer, written); err != nil {
		return err
	}
	cli.printf("event %d   %s", uint64(written.Index)+1, sidecar.HarnessSanitizeLine(written.State))
	if written.Code != "" {
		cli.printf(" (%s)", sidecar.HarnessSanitizeLine(string(written.Code)))
	}
	cli.printf("\n")
	return nil
}
