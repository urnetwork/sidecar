//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods of the check itself (DESIGN-COMPUTE §27.5, §27.9, §27.10), beside its approval settings
// (safety_daemon.go), over the Sidecar of the call's network, in a control session alone:
//
//	approvals.check         where the check stands on this device (SafetyCheck); it asks the network nothing
//	approvals.check_get     brings the check's files now and answers at once where it stands
//	approvals.check_cancel  stops that; what came stays for the next one
//	approvals.mark          the person's word that an act the check approved should have been asked (safety_marks.go), on
//	                        their confirmed act, refused under a harness process as approvals.mode is
//
// Params are read strictly. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
)

const (
	DaemonMethodApprovalsCheck       = "approvals.check"
	DaemonMethodApprovalsCheckGet    = "approvals.check_get"
	DaemonMethodApprovalsCheckCancel = "approvals.check_cancel"
	DaemonMethodApprovalsMark        = "approvals.mark"
)

// approvals.mark's refusals, before anything is read.
var (
	errDaemonApprovalsMarkUnconfirmed  = errors.New("an automatic approval is marked only on the person's confirmed act in a control session")
	errDaemonApprovalsMarkUnderHarness = errors.New("an automatic approval is marked by a person, never under a harness process (§27.10)")
	errDaemonApprovalsMarkParams       = errors.New("approvals.mark takes an optional network string and an approval_id")
)

// The params of the three methods about the check: the call's network, empty for .ur's or the only one.
type DaemonApprovalsCheckParams struct {
	Network string `json:"network,omitempty"`
}

// approvals.mark's params: the call's network and the approval.
type DaemonApprovalsMarkParams struct {
	Network    string `json:"network,omitempty"`
	ApprovalId *Id    `json:"approval_id"`
}

// approvals.mark's answer: the approval, now marked.
type DaemonApprovalsMarkReply struct {
	ApprovalId Id `json:"approval_id"`
}

// The methods about the check and the mark.
func DaemonSafetyCheckMethods() []*DaemonMethod {
	return []*DaemonMethod{
		daemonSafetyCheckMethod(DaemonMethodApprovalsCheck, nil),
		daemonSafetyCheckMethod(DaemonMethodApprovalsCheckGet, func(ctx context.Context, sidecar *Sidecar) error {
			return sidecar.GetSafetyCheck(ctx)
		}),
		daemonSafetyCheckMethod(DaemonMethodApprovalsCheckCancel, func(ctx context.Context, sidecar *Sidecar) error {
			return sidecar.CancelSafetyCheck()
		}),
		daemonSafetyMarkMethod(daemonSafetyApprovalUnderHarness),
	}
}

// One method that does act, where it has one, and answers where the check stands.
func daemonSafetyCheckMethod(name string, act func(ctx context.Context, sidecar *Sidecar) error) *DaemonMethod {
	return &DaemonMethod{
		Name:    name,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
				return nil, errors.New("the check is read in a control session on a network")
			}
			if len(call.Params) != 0 {
				if err := decodeDaemonApprovalsParams(call.Params, &DaemonApprovalsCheckParams{}); err != nil {
					return nil, errors.New("the check takes only an optional network string")
				}
			}
			if act != nil {
				if err := act(ctx, call.Sidecar); err != nil {
					return nil, err
				}
			}
			return call.Sidecar.SafetyCheck(ctx)
		},
	}
}

// approvals.mark with underHarness naming whether the caller runs under a harness process.
func daemonSafetyMarkMethod(underHarness func(ctx context.Context, call *DaemonCall) bool) *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodApprovalsMark,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil || !call.Confirmed {
				return nil, errDaemonApprovalsMarkUnconfirmed
			}
			params := &DaemonApprovalsMarkParams{}
			if err := decodeDaemonApprovalsParams(call.Params, params); err != nil || params.ApprovalId == nil {
				return nil, errDaemonApprovalsMarkParams
			}
			if underHarness(ctx, call) {
				return nil, errDaemonApprovalsMarkUnderHarness
			}
			if err := call.Sidecar.MarkSafetyApproval(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, *params.ApprovalId); err != nil {
				return nil, err
			}
			return &DaemonApprovalsMarkReply{ApprovalId: *params.ApprovalId}, nil
		},
	}
}
