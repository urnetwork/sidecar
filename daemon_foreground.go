//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// One network's app-role lifecycle on the authenticated daemon control socket (AN-3, AN-45).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// The desktop SDK's lifecycle methods. Reports and grants require a confirmed control request.
func DaemonSidecarForegroundMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodSidecarForeground, Network: true, Confirm: true, Handler: daemonSetForeground},
		{Name: DaemonMethodSidecarPaused, Network: true, Handler: daemonGetPaused},
		{Name: DaemonMethodSidecarRunWindow, Network: true, Confirm: true, Handler: daemonRunWindow},
	}
}

// Requires the app's control session and the resolved network, with confirmation for acts.
func checkDaemonForegroundCall(call *DaemonCall, confirmed bool) error {
	if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil || (confirmed && !call.Confirmed) {
		return errors.New("a foreground call needs a network in a control session")
	}
	return nil
}

// Reports the UI's visibility to the app role. The daemon's continuous role is independent of it.
func daemonSetForeground(ctx context.Context, call *DaemonCall) (any, error) {
	if err := checkDaemonForegroundCall(call, true); err != nil {
		return nil, err
	}
	var params SidecarForegroundParams
	if err := json.Unmarshal(call.Params, &params); err != nil || params.On == nil {
		return nil, errors.New("a foreground report needs an on value")
	}
	call.Sidecar.SetForeground(*params.On)
	return nil, nil
}

// Reads the selected role's admission state.
func daemonGetPaused(ctx context.Context, call *DaemonCall) (any, error) {
	if err := checkDaemonForegroundCall(call, false); err != nil {
		return nil, err
	}
	paused := call.Sidecar.ForegroundPaused()
	return SidecarForegroundReply{Paused: &paused}, nil
}

// Holds a grant until its deadline or early end. A lost control session releases its grant immediately.
func daemonRunWindow(ctx context.Context, call *DaemonCall) (any, error) {
	if err := checkDaemonForegroundCall(call, true); err != nil {
		return nil, err
	}
	var params SidecarForegroundParams
	if err := json.Unmarshal(call.Params, &params); err != nil {
		return nil, errors.New("a window needs a kind and a budget")
	}
	done, release, err := call.Sidecar.OpenForegroundWindow(params.Kind, params.BudgetMillis)
	if err != nil || done == nil {
		return nil, err
	}
	defer release()
	select {
	case <-done:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-call.SessionDone:
		return nil, errors.New("the window's control session ended")
	}
}
