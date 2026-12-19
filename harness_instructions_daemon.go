//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The desktop daemon's local control methods for the person's standing
// instructions. The write requires the same confirmed act as other vault
// settings, and both methods require a caller outside hosted Harness runs.

package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
)

// The request did not name the expected inputs. The error carries no text from the request.
var errHarnessInstructionsDaemonParams = errors.New("invalid standing instructions request")

// The standing-instructions methods over the selected Sidecar. The daemon host
// checks the caller against its hosted runs, including other networks' runs.
func HarnessInstructionsDaemonMethods(underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	person := func(ctx context.Context, call *DaemonCall) bool {
		return call.Sidecar != nil && call.Hello != nil && call.Hello.Mode == DaemonModeControl &&
			call.Hello.PeerPid > 0 && underHarness != nil && !underHarness(ctx, call)
	}
	return []*DaemonMethod{
		{
			Name:    HarnessDaemonMethodInstructionsShow,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				if len(call.Params) != 0 {
					params := &HarnessInstructionsShowParams{}
					if err := jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)); err != nil {
						return nil, errHarnessInstructionsDaemonParams
					}
				}
				return call.Sidecar.HarnessInstructions(ctx)
			},
		},
		{
			Name:    HarnessDaemonMethodInstructionsSet,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if !call.Confirmed || !person(ctx, call) {
					return nil, ErrHarnessPersonOnly
				}
				params := &HarnessInstructionsSetParams{}
				if err := jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)); err != nil ||
					params.VaultId == (Id{}) {
					return nil, errHarnessInstructionsDaemonParams
				}
				if params.BeforeParallel != nil || params.Parallel != nil {
					if params.BeforeParallel == nil || params.Parallel == nil || params.BeforeDeadline != nil || params.Deadline != nil || params.Before != nil || params.Text != nil {
						return nil, errHarnessInstructionsDaemonParams
					}
					return nil, call.Sidecar.SetHarnessParallelDefaults(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, params.VaultId, *params.BeforeParallel, *params.Parallel)
				}
				if params.BeforeDeadline != nil || params.Deadline != nil {
					if params.BeforeDeadline == nil || params.Deadline == nil || params.Before != nil || params.Text != nil {
						return nil, errHarnessInstructionsDaemonParams
					}
					return nil, call.Sidecar.SetHarnessDeadlineDefaults(ctx, &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, params.VaultId, *params.BeforeDeadline, *params.Deadline)
				}
				if params.Before == nil || params.Text == nil {
					return nil, errHarnessInstructionsDaemonParams
				}
				return nil, call.Sidecar.SetHarnessInstructions(ctx,
					&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}, params.VaultId, *params.Before, *params.Text)
			},
		},
	}
}
