//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's rule methods for Bridge's blocked endpoint (listeners_rule_plan.go; DESIGN-UI BR4, AN-21), which a
// desktop app's remote backend calls as a phone's local one calls the component: listeners.plan_rule reads, from any
// caller, and listeners.add_rule is a Confirm method, the person's own act, from control with the app's confirmation
// and refused to a caller with a harness process among its ancestors. A plan is held by the network's component, so
// an add names a plan the same network's plan_rule made. Errors name no value.

package sidecar

import (
	"context"
)

// listeners.plan_rule's params: the entry, as List's answer names it, with its device's sidecar id.
type DaemonListenersPlanRuleParams struct {
	Network string `json:"network,omitempty"`
	Sidecar string `json:"sidecar"`
	Kind    string `json:"kind"`
	// tcp or udp; empty is tcp
	Proto string `json:"proto,omitempty"`
	Port  int64  `json:"port"`
}

// listeners.add_rule's params: the plan plan_rule answered.
type DaemonListenersAddRuleParams struct {
	Network string `json:"network,omitempty"`
	PlanId  string `json:"plan_id"`
}

// listeners.plan_rule: PlanRule's answer, as a local Sidecar's Listeners().PlanRule gives it.
func (self *DaemonListeners) planRule(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersPlanRuleParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return component.PlanRule(ctx, &ListenersRuleEntry{Sidecar: params.Sidecar, Kind: params.Kind, Proto: params.Proto, Port: params.Port})
}

// listeners.add_rule: AddRule's answer, a Confirm method.
func (self *DaemonListeners) addRule(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersAddRuleParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return component.AddRule(ctx, daemonBridgeOrigin(call).Act, self.underHarness(ctx, call), params.PlanId)
}
