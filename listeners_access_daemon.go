//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for access to a blocked entry (listeners_access.go; DESIGN-UI BR4), which a desktop app's remote
// backend calls as a phone's local one calls the component. listeners.plan_access names members, so the person's own app
// alone reads it. listeners.ask_access and listeners.cancel_access are Confirm methods, refused to a caller with a harness
// process among its ancestors. Errors name no value.

package sidecar

import "context"

// listeners.plan_access's params: the entry as List's answer names it, and for how long, 0 for the rule's default.
type DaemonListenersPlanAccessParams struct {
	Network string `json:"network,omitempty"`
	ListenersRuleEntry
	ForMs int64 `json:"for_ms,omitempty"`
}

// listeners.ask_access's params.
type DaemonListenersAskAccessParams struct {
	Network string `json:"network,omitempty"`
	ListenersAccessAsk
}

// listeners.cancel_access's params.
type DaemonListenersCancelAccessParams struct {
	Network string `json:"network,omitempty"`
	ListenersRuleEntry
}

// PlanAccess's answer, as a local Sidecar's Listeners().PlanAccess gives it.
func (self *DaemonListeners) planAccess(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersPlanAccessParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return component.PlanAccess(ctx, &params.ListenersRuleEntry, params.ForMs)
}

// AskAccess's answer.
func (self *DaemonListeners) askAccess(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersAskAccessParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return component.AskAccess(ctx, daemonBridgeOrigin(call).Act, self.underHarness(ctx, call), &params.ListenersAccessAsk)
}

// CancelAccess's answer.
func (self *DaemonListeners) cancelAccess(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonListenersCancelAccessParams{}
	if err := decodeDaemonListenersParams(call, params); err != nil {
		return nil, err
	}
	component, err := self.component(call)
	if err != nil {
		return nil, err
	}
	return component.CancelAccess(ctx, daemonBridgeOrigin(call).Act, self.underHarness(ctx, call), &params.ListenersRuleEntry)
}
