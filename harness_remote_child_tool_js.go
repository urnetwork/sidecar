//go:build !ios_extension && !sidecar_http && js

package sidecar

import "context"

// The page cannot sign a native launch proof.
func (self *Harness) launchOnRemote(ctx context.Context, caller *harnessAgent, spec *HarnessLaunchSpec) (*harnessAgentOut, error) {
	return nil, ErrHarnessToolOff
}
