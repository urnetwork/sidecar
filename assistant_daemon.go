//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The daemon's methods for outside assistants on this computer, for ur and the desktop apps (owner decision 1597). All are
// the person's alone: a process under a harness is refused, so no agent opens the computer, lets one more in, or reads
// who is.

package sidecar

import "context"

// See the file header.
func assistantDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	method := func(name string, act func(assistants *Assistants, ctx context.Context) (string, error)) *DaemonMethod {
		confirm := act != nil
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if confirm && !call.Confirmed || source.underHarness == nil || source.underHarness(ctx, call) {
				return nil, ErrHarnessPersonOnly
			}
			if err := harnessDaemonParams(call, &DaemonAssistantsParams{}); err != nil {
				return nil, err
			}
			if call.Sidecar == nil {
				return nil, ErrSidecarNoIdentity
			}
			assistants, err := call.Sidecar.Assistants()
			if err != nil {
				return nil, err
			}
			reply := &DaemonAssistantsReply{}
			if confirm {
				if reply.Refused, err = act(assistants, ctx); err != nil {
					return nil, err
				}
			}
			reply.View, err = assistants.View(ctx)
			return reply, err
		}}
	}
	return []*DaemonMethod{
		method(DaemonMethodAssistantsStatus, nil),
		method(DaemonMethodAssistantsTurnOn, (*Assistants).TurnOn),
		method(DaemonMethodAssistantsTurnOff, (*Assistants).TurnOff),
		method(DaemonMethodAssistantsConnect, (*Assistants).Connect),
	}
}
