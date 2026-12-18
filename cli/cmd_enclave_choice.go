// The common person-only review and confirmation used by a saved enclave's
// keeper and egress commands. A daemon call never supplies its own actor.
package main

import (
	"context"
	"errors"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Only a confirmation sends a previous plan.
type urEnclaveChoiceParams[Review any] struct {
	Network   string     `json:"network,omitempty"`
	EnclaveId sidecar.Id `json:"enclave_id"`
	Choice    string     `json:"choice"`
	Review    *Review    `json:"review,omitempty"`
}

// The sponsor's store and current evidence, accessed on the member device.
type urEnclaveChoice[Review any] interface {
	Plan(context.Context, sidecar.Id, string) (*Review, error)
	Confirm(context.Context, Review, sidecar.SidecarActOrigin) error
}

// Only a person on the selected network may review and confirm.
func (self *urDaemonNetwork) enclaveChoiceDevice(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.Sidecar, error) {
	running, err := self.enclaveNetwork(call, network)
	if err != nil {
		return nil, err
	}
	pid := urCallPid(call)
	if pid <= 0 || running.HarnessAncestor(ctx, pid) {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	return running, nil
}

// Decode both requests the same way. The caller cannot change either the
// selected enclave or the choice when returning a displayed review.
func urEnclaveChoiceMethods[Review any](plan string, save string, device func(context.Context, *sidecar.DaemonCall, string) (urEnclaveChoice[Review], error),
	matches func(*Review, sidecar.Id, string) bool) []*sidecar.DaemonMethod {
	method := func(name string, confirm bool) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEnclaveChoiceParams[Review]{}
			if err := decodeUrParams(call, params); err != nil || params.EnclaveId == (sidecar.Id{}) || params.Choice == "" ||
				confirm != (params.Review != nil) || confirm && (!call.Confirmed || !matches(params.Review, params.EnclaveId, params.Choice)) {
				return nil, sidecar.ErrEnclaveSettingsConflict
			}
			controller, err := device(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			if !confirm {
				return controller.Plan(ctx, params.EnclaveId, params.Choice)
			}
			if err := controller.Confirm(ctx, *params.Review, sidecar.SidecarActConfirmed); err != nil {
				return nil, err
			}
			return struct{}{}, nil
		}}
	}
	return []*sidecar.DaemonMethod{method(plan, false), method(save, true)}
}

// Omission is unambiguous only when a unique saved card can be resolved.
func urEnclaveSingleName(ctx context.Context, cli *urCli, network string) (string, error) {
	result := &urEnclaveSummaryReply{}
	if err := cli.callDaemon(ctx, urEnclaveSummaryMethod, &urEnclaveSummaryParams{Network: network}, false, result); err != nil {
		return "", err
	}
	if len(result.Cards) == 0 {
		return "", sidecar.ErrEnclaveNameMissing
	}
	if len(result.Cards) != 1 || result.Cards[0] == nil || result.Cards[0].Name == "" {
		return "", errors.New("specify an enclave name before the setting")
	}
	return result.Cards[0].Name, nil
}

// Name omission is allowed only when the member has exactly one card.
func urEnclaveChoicePlan[Review any](ctx context.Context, cli *urCli, options docopt.Opts, method string, arg string) (*urEnclaveChoiceParams[Review], string, error) {
	network, name := urOptionString(options, "--network"), urOptionString(options, "<name>")
	choice := urOptionString(options, arg)
	if choice == "" {
		return nil, "", sidecar.ErrEnclaveSettingsInvalid
	}
	if name == "" {
		single, err := urEnclaveSingleName(ctx, cli, network)
		if err != nil {
			return nil, "", err
		}
		name = single
	}
	id, err := urResolveEnclaveId(ctx, cli, network, name)
	if err != nil {
		return nil, "", err
	}
	params := &urEnclaveChoiceParams[Review]{Network: network, EnclaveId: id, Choice: choice}
	review := new(Review)
	if err := cli.callDaemon(ctx, method, params, false, review); err != nil {
		return nil, "", err
	}
	params.Review = review
	return params, name, nil
}
