//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package tuning

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The tuning methods over the daemon's Sidecars. What spends, changes, sends or removes is a Confirm method, whose
// confirmation the daemon takes from no agent (daemon_method_rules.go), so its handler asks for nothing more.
// underHarness tells whether a call comes from under one of the hosted networks' harness processes; nil reads as if
// every call did.
func (self *Service) Methods(underHarness func(ctx context.Context, call *sidecar.DaemonCall) bool) []*sidecar.DaemonMethod {
	// no agent, as far as this computer can tell
	outside := func(ctx context.Context, call *sidecar.DaemonCall) bool {
		return call.Hello != nil && call.Hello.Mode == sidecar.DaemonModeControl && call.Hello.PeerPid > 0 && underHarness != nil && !underHarness(ctx, call)
	}
	method := func(name string, confirm bool, answer func(ctx context.Context, call *sidecar.DaemonCall, params *Params) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &Params{}
			if 0 < len(call.Params) {
				if err := jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)); err != nil {
					return nil, errParams
				}
			}
			return answer(ctx, call, params)
		}}
	}
	plain := func(name string) func(ctx context.Context, call *sidecar.DaemonCall, params *Params) (any, error) {
		return func(ctx context.Context, call *sidecar.DaemonCall, params *Params) (any, error) {
			return self.answer(ctx, call.Sidecar, name, params, call.SessionDone)
		}
	}
	methods := []*sidecar.DaemonMethod{
		method(MethodFile, false, func(ctx context.Context, call *sidecar.DaemonCall, params *Params) (any, error) {
			agent := !outside(ctx, call)
			if agent && params.WithName {
				return nil, errPersonOnly
			}
			answer, err := plain(MethodFile)(ctx, call, params)
			if view, ok := answer.(*FileView); ok && err == nil && agent {
				// a name that may be the person's own word is theirs to see and to send
				view.OwnName = ""
			}
			return answer, err
		}),
	}
	for _, name := range []string{MethodModels, MethodEstimate, MethodStatus} {
		methods = append(methods, method(name, false, func(ctx context.Context, call *sidecar.DaemonCall, params *Params) (any, error) {
			answer, err := plain(name)(ctx, call, params)
			switch {
			case outside(ctx, call):
				return answer, err
			case errors.Is(err, sidecar.ErrInferModelUnavailable):
				// its reason may name the person's key and what stopped it
				return nil, sidecar.ErrInferModelUnavailable
			case err != nil:
				return nil, err
			}
			return withoutKeys(answer), nil
		}))
	}
	for _, name := range []string{MethodStart, MethodStop, MethodGo, MethodUse, MethodBack, MethodSend, MethodForget} {
		methods = append(methods, method(name, true, plain(name)))
	}
	return methods
}

// answer as an agent reads it. Of a person's own key it says that the model exists and at most that it can't be used
// now: no price, no amount or limit a price could be told from, and not what stopped it (DESIGN-THIRD-PASS §56.12).
func withoutKeys(answer any) any {
	hidden := func(subject *Subject) *Subject {
		clone := *subject
		clone.Price = nil
		return &clone
	}
	uncounted := func(estimate *Estimate) *Estimate {
		if estimate == nil {
			return nil
		}
		clone := *estimate
		clone.LikelyNanoUsd, clone.MostNanoUsd, clone.PriceUnknown, clone.Limit = 0, 0, false, Limit{}
		return &clone
	}
	switch answer := answer.(type) {
	case []*ModelView:
		for _, view := range answer {
			if view.Pays == paysKey && view.WhyId != "" {
				view.WhyId, view.Why = WhyUnavailable, "it can't be used now"
			}
		}
	case *EstimateView:
		if answer.Subject.Counting == CountEntered {
			return &EstimateView{Subject: hidden(answer.Subject), Estimate: uncounted(answer.Estimate)}
		}
	case *StatusView:
		for i, view := range answer.Tunings {
			if view.Subject.Counting != CountEntered {
				continue
			}
			clone := *view
			clone.Subject, clone.Left = hidden(view.Subject), uncounted(view.Left)
			clone.Limit, clone.SpentNanoUsd = Limit{}, 0
			if clone.Pause == PauseKeyLimit {
				clone.Pause = PauseRefused
			}
			answer.Tunings[i] = &clone
		}
	}
	return answer
}
