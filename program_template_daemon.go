//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Template methods are reachable from a control session only. An ancestor check is
// mandatory even on the confirmed call. The caller cannot supply repository data.
//
// An approved install fetches its tools and makes its first run before it answers,
// and each check has a time of its own (minutes, in the release's own templates),
// so the daemon's request bound stands still for it.

package sidecar

import "context"

const (
	DaemonMethodProgramTemplatePreview = "program.template.preview"
	DaemonMethodProgramTemplateInstall = "program.template.install"
)

// Registers the person's preview and install on a local daemon.
func ProgramTemplateDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	underHarness := programDaemonUnderHarness(daemon)
	device := func(call *DaemonCall, network string) (*Sidecar, error) {
		id, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		member, ok := daemon.SidecarForNetwork(id)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return member, nil
	}
	open := func(call *DaemonCall, network string) (*ProgramStanding, error) {
		member, err := device(call, network)
		if err != nil {
			return nil, err
		}
		return member.ProgramStanding()
	}
	methods := append(programTemplateDaemonMethods(underHarness, open), programTemplateReviewMethods(underHarness, open)...)
	return append(methods, enclaveProviderMethod(underHarness, device))
}

// Whether a template or an import can be installed at all, which an app asks before it offers a review.
func enclaveProviderMethod(underHarness func(context.Context, *DaemonCall) bool, device func(*DaemonCall, string) (*Sidecar, error)) *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodEnclaveProvider, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &EnclaveProviderParams{}
		if err := programDaemonParams(call, DaemonMethodEnclaveProvider, params); err != nil {
			return nil, err
		}
		if underHarness == nil || underHarness(ctx, call) {
			return nil, ErrProgramPersonAct
		}
		member, err := device(call, params.Network)
		if err != nil {
			return nil, err
		}
		return member.EnclaveProvider(), nil
	}}
}

// Both steps verify the control session and the caller independently.
func programTemplateDaemonMethods(underHarness func(context.Context, *DaemonCall) bool, open func(*DaemonCall, string) (*ProgramStanding, error)) []*DaemonMethod {
	var methods []*DaemonMethod
	for _, name := range []string{DaemonMethodProgramTemplatePreview, DaemonMethodProgramTemplateInstall} {
		methods = append(methods, &DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			request := &ProgramTemplateRequest{}
			if err := programDaemonParams(call, name, request); err != nil {
				return nil, err
			}
			if underHarness == nil || underHarness(ctx, call) {
				return nil, ErrProgramPersonAct
			}
			if name == DaemonMethodProgramTemplateInstall {
				defer daemonPersonWait(ctx)()
			}
			service, err := open(call, request.Network)
			if err != nil {
				return nil, err
			}
			if name == DaemonMethodProgramTemplatePreview {
				return service.PreviewTemplate(ctx, request)
			}
			return service.InstallTemplate(ctx, request, call.Confirmed)
		}})
	}
	return methods
}
