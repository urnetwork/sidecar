//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's methods for outside assistants on this computer, for ur and the desktop apps (owner decision 1597). All are
// the person's alone: a process under a harness is refused, so no agent opens the computer, lets one more in, or reads
// who is.

package sidecar

import (
	"context"
	"errors"
)

// See the file header.
func assistantDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	method := func(name string, confirm bool, act func(ctx context.Context, here assistantsHere) error) *DaemonMethod {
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
			if act != nil {
				here := assistants.server()
				if here == nil || assistants.Refusal() != AssistantServes {
					reply.Refused = AssistantsRefusedDevice
				} else if err := act(ctx, here); err != nil {
					if reply.Refused = assistantsRefusalOf(err); reply.Refused == "" {
						return nil, err
					}
				}
			}
			reply.View, err = assistants.View(ctx)
			return reply, err
		}}
	}
	return []*DaemonMethod{
		method(DaemonMethodAssistantsStatus, false, nil),
		method(DaemonMethodAssistantsTurnOn, true, func(ctx context.Context, here assistantsHere) error {
			ctx, cancel := context.WithTimeout(ctx, assistantTurnOnTimeout)
			defer cancel()
			return here.TurnOn(ctx)
		}),
		method(DaemonMethodAssistantsTurnOff, true, func(ctx context.Context, here assistantsHere) error {
			if err := here.TurnOff(ctx); err != nil {
				return errors.Join(errAssistantNotKept, err)
			}
			return nil
		}),
		method(DaemonMethodAssistantsConnect, true, func(ctx context.Context, here assistantsHere) error { return here.OpenWindow() }),
	}
}

var errAssistantNotKept = errors.New("assistants: it is off, and this couldn't be kept")

func assistantsRefusalOf(err error) string {
	switch {
	case errors.Is(err, errAssistantNotKept):
		return AssistantsRefusedNotKept
	case errors.Is(err, ErrAssistantOff):
		return AssistantsRefusedOff
	case errors.Is(err, ErrAssistantServe):
		return AssistantsRefusedDevice
	}
	return ""
}
