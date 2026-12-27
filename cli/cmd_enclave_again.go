// New enclave in one tap, for the apps that act through this daemon (DESIGN-THIRD-PASS.md entry 5, part D). There is no
// ur command for it, and no tool: it is a button, whose terms stand beside it.

package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// The offer and the wait read, the tap and the taking back are a person's.
const (
	urEnclaveAgainOfferMethod  = "enclave.again_offer"
	urEnclaveAgainMethod       = "enclave.again"
	urEnclaveAgainWaitMethod   = "enclave.again_wait"
	urEnclaveAgainCancelMethod = "enclave.again_cancel"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveAgainMethods)
}

// The launcher's acts for one more enclave.
type urEnclaveAgain interface {
	AgainOffer(context.Context) (*sidecar.EnclaveAgainOffer, error)
	AgainAnswer(context.Context, sidecar.EnclaveAgainOffer, sidecar.SidecarActOrigin) (*sidecar.EnclaveAgainAnswer, error)
	AgainWait(context.Context, sidecar.Id) (*sidecar.EnclaveAgainState, error)
	AgainCancel(sidecar.Id, sidecar.SidecarActOrigin) error
}

// Offer is what stood beside the button, for a tap alone. EnclaveId names a start, for the wait and the taking back.
type urEnclaveAgainParams struct {
	Network   string                     `json:"network,omitempty"`
	Offer     *sidecar.EnclaveAgainOffer `json:"offer,omitempty"`
	EnclaveId *sidecar.Id                `json:"enclave_id,omitempty"`
}

// What this computer's daemon has for them.
type urEnclaveAgainTarget interface {
	urEnclaveLaunchTarget
	// Whether pid runs under a harness process of any network's run here.
	harnessCaller(ctx context.Context, pid int) bool
}

// The four methods. Each refuses a caller with a harness of any hosted network above it, so an agent can read none of
// this either.
func urEnclaveAgainMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveAgainTarget)
	if !ok {
		return nil
	}
	method := func(name string, confirm bool, offer bool, start bool, run func(context.Context, urEnclaveAgain, *urEnclaveAgainParams) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{
			Name: name, Confirm: confirm,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if confirm && !call.Confirmed {
					return nil, sidecar.ErrHarnessPersonOnly
				}
				if pid := urCallPid(call); pid <= 0 || host.harnessCaller(ctx, pid) {
					return nil, sidecar.ErrHarnessPersonOnly
				}
				params := &urEnclaveAgainParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if offer != (params.Offer != nil) || start != (params.EnclaveId != nil) {
					return nil, sidecar.ErrEnclaveSettingsInvalid
				}
				launcher, err := host.enclaveLauncher(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				again, ok := launcher.(urEnclaveAgain)
				if !ok {
					return nil, sidecar.ErrEnclaveSettingsUnavailable
				}
				if start && !confirm {
					// the wait is on the person's answer, here or on another device: it ends with that or with the caller
					waitCtx, end := call.PersonWait(ctx)
					defer end()
					return run(waitCtx, again, params)
				}
				return run(ctx, again, params)
			},
		}
	}
	return []*sidecar.DaemonMethod{
		method(urEnclaveAgainOfferMethod, false, false, false, func(ctx context.Context, again urEnclaveAgain, _ *urEnclaveAgainParams) (any, error) {
			return again.AgainOffer(ctx)
		}),
		method(urEnclaveAgainMethod, true, true, false, func(ctx context.Context, again urEnclaveAgain, params *urEnclaveAgainParams) (any, error) {
			return again.AgainAnswer(ctx, *params.Offer, sidecar.SidecarActConfirmed)
		}),
		method(urEnclaveAgainWaitMethod, false, false, true, func(ctx context.Context, again urEnclaveAgain, params *urEnclaveAgainParams) (any, error) {
			return again.AgainWait(ctx, *params.EnclaveId)
		}),
		method(urEnclaveAgainCancelMethod, true, false, true, func(ctx context.Context, again urEnclaveAgain, params *urEnclaveAgainParams) (any, error) {
			if err := again.AgainCancel(*params.EnclaveId, sidecar.SidecarActConfirmed); err != nil {
				return nil, err
			}
			return &urEnclaveResolveReply{EnclaveId: params.EnclaveId.String()}, nil
		}),
	}
}
