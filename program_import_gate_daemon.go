//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Personal import calls are local control methods only. Even a confirmed caller
// descended from a harness cannot detect, get or read an import.

package sidecar

import "context"

const (
	DaemonMethodPackDetect = "import.detect"
	DaemonMethodPackGet    = "import.get"
	DaemonMethodPackList   = "import.list"
)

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
		if member.settings == nil || member.settings.Program == nil {
			return nil, ErrProgramImportUnavailable
		}
		return member.settings.Program, nil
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
			settings, err := open(call, request.Network)
			if err != nil {
				return nil, err
			}
			switch name {
			case DaemonMethodPackDetect:
				return settings.DetectPack(ctx, request)
			case DaemonMethodPackGet:
				return settings.GetPack(ctx, request.Reference, call.Confirmed)
			default:
				return settings.InstalledPacks(ctx, request.Input)
			}
		}})
	}
	return methods
}
