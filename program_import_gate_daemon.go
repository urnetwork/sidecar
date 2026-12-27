//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Personal import calls are local control methods only. Even a confirmed caller
// descended from a harness cannot detect, get or read an import.
//
// A Get and an update wait for the person's approval, on another device for most, and then for the setup, each within a
// bound of its own (ApprovalRequestTimeout, the values' SetupMinutes), so the daemon's request bound stands still for both. So it
// does for a control that waits on (ProgramPackControl.Waits): a Retry starts a machine, which takes minutes (§43.7).

package sidecar

import "context"

// Resolves the member on the daemon, with no fallback to a different network.
func ProgramPackDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	return programPackDaemonMethods(programDaemonUnderHarness(daemon), func(call *DaemonCall, network string) (*ProgramSettings, error) {
		id, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		member, ok := daemon.SidecarForNetwork(id)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return member.ProgramPacks()
	})
}

// Never accept a confirmation in place of the harness-ancestor check.
func programPackDaemonMethods(underHarness func(context.Context, *DaemonCall) bool, open func(*DaemonCall, string) (*ProgramSettings, error)) []*DaemonMethod {
	var methods []*DaemonMethod
	for _, name := range []string{DaemonMethodPackDetect, DaemonMethodPackGet, DaemonMethodPackList} {
		methods = append(methods, &DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			request := &ProgramPackRequest{}
			if err := programDaemonParams(call, name, request); err != nil {
				return nil, err
			}
			if underHarness == nil || underHarness(ctx, call) {
				return nil, ErrProgramPersonAct
			}
			if request.Copy != nil && name != DaemonMethodPackDetect {
				return nil, ErrProgramImportTree
			}
			settings, err := open(call, request.Network)
			if err != nil {
				return nil, err
			}
			switch name {
			case DaemonMethodPackDetect:
				return settings.DetectPack(ctx, request)
			case DaemonMethodPackGet:
				defer daemonPersonWait(ctx)()
				return settings.GetPack(ctx, request.Reference, request.Offer, call.Confirmed)
			default:
				return settings.ShownPacks(ctx, request.Input)
			}
		}})
	}
	methods = append(methods, &DaemonMethod{Name: DaemonMethodPackControl, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		request := &ProgramPackControl{}
		if err := programDaemonParams(call, DaemonMethodPackControl, request); err != nil {
			return nil, err
		}
		if underHarness == nil || underHarness(ctx, call) {
			return nil, ErrProgramPersonAct
		}
		if !call.Confirmed {
			return nil, ErrProgramConfirmationRequired
		}
		if !importRequestFields(call.Params, true) {
			return nil, ErrProgramInvalid
		}
		settings, err := open(call, request.Network)
		if err != nil {
			return nil, err
		}
		if request.Waits() {
			defer daemonPersonWait(ctx)()
		}
		return settings.ControlPack(ctx, request, call.Confirmed)
	}})
	return append(methods, programPackChangeMethods(underHarness, open)...)
}
