//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's two methods for the one list of what the person approved that lasts (standing_approvals_list.go), for ur
// and the desktop apps. Both are the person's alone: a process under a harness is refused, since the list says what the
// person allowed all of their agents, and what is taken back is asked for again.

package sidecar

import "context"

// The daemon methods for standing approvals, which refuse calls from under a harness.
func standingApprovalDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	method := func(name string, confirm bool, act func(ctx context.Context, call *DaemonCall, approvals *StandingApprovals, params *DaemonStandingApprovalsParams, reply *DaemonStandingApprovalsReply) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if confirm && !call.Confirmed || source.underHarness == nil || source.underHarness(ctx, call) {
				return nil, ErrHarnessPersonOnly
			}
			params := &DaemonStandingApprovalsParams{}
			if err := harnessDaemonParams(call, params); err != nil {
				return nil, err
			}
			if call.Sidecar == nil {
				return nil, ErrSidecarNoIdentity
			}
			approvals, err := call.Sidecar.StandingApprovals()
			if err != nil {
				return nil, err
			}
			reply := &DaemonStandingApprovalsReply{}
			if err := act(ctx, call, approvals, params, reply); err != nil {
				if reply.Refused = StandingApprovalRefusalOf(err); reply.Refused == "" {
					return nil, err
				}
			}
			return reply, nil
		}}
	}
	return []*DaemonMethod{
		method(DaemonMethodApprovalsStanding, false, func(ctx context.Context, call *DaemonCall, approvals *StandingApprovals, params *DaemonStandingApprovalsParams, reply *DaemonStandingApprovalsReply) (err error) {
			reply.Reading, err = approvals.Read(ctx)
			return err
		}),
		method(DaemonMethodApprovalsTakeBack, true, func(ctx context.Context, call *DaemonCall, approvals *StandingApprovals, params *DaemonStandingApprovalsParams, reply *DaemonStandingApprovalsReply) (err error) {
			var check SidecarPresenceCheck
			if source.presence != nil {
				check = source.presence(call.Sidecar)
			}
			reply.TakenBack, err = approvals.TakeBack(ctx, params.Id, SidecarActConfirmed, check)
			return err
		}),
	}
}
