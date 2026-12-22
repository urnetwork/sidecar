//go:build !ios_extension && !sidecar_http && js && sidecar_page

package sidecar

import "context"

// The Worker has no native terminal capability.
type sshPersonTerminals struct{}

// No state, subscriptions or terminal streams exist in this build.
func (*sshPersonTerminals) close() {}

// Refuse even an internal attempt, before inspecting the guest name.
func (*HarnessRemoteControl) terminalCall(context.Context, *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	return nil, ErrHarnessRpcRefused
}
