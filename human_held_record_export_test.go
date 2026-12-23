//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// Keeps input beside its run as a call that waits at the dialog itself does.
func RecordHeldHumanInputForTest(ctx context.Context, owner *Sidecar, agentId Id, input *HarnessHumanInput) error {
	return owner.recordHeldHumanInput(ctx, agentId, input)
}
