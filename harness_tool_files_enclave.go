//go:build !ios_extension && !sidecar_http && !js

// The enclave delegates Pi's parsing, formatting, line limits, edit
// checks and file-name snapshots to the ordinary tools. Their workspace
// is pinned to this daemon's container, with no fallback to a host path.
package sidecar

import (
	"context"
)

// Reuse the same schema and tier. Every result is untrusted.
type harnessEnclaveFileTool struct {
	HarnessTool
	container HarnessContainer
}

// Persist taint before even a failed open. Passing a local workspace or
// an old incarnation to an enclave tool cannot grant file authority.
func (self *harnessEnclaveFileTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Profile() != HarnessProfileEnclave || call.Run() == nil || self.container == nil ||
		call.workspace == nil || call.workspace.container == nil || !call.workspace.container.belongsTo(self.container) {
		return nil, ErrHarnessContainerUnavailable
	}
	if marks, err := call.Run().Marks(); err != nil || marks&HarnessMarkPrivate != 0 && call.Run().crossingRole() == nil {
		return nil, errHarnessBashPrivate
	}
	if err := call.Run().Taint(ctx, harnessContainerTaint); err != nil {
		return nil, err
	}
	if err := call.workspace.container.admit(ctx); err != nil {
		return nil, err
	}
	result, err := self.HarnessTool.Execute(ctx, callId, args, update)
	if err != nil {
		return nil, err
	}
	if !call.workspace.container.belongsTo(self.container) {
		return nil, ErrHarnessContainerUnavailable
	}
	result.Trust = HarnessToolUntrusted
	return result, nil
}

// See harnessContainerTool. Even a failed open crosses.
func (self *harnessEnclaveFileTool) entersContainer([]byte) bool { return true }

// Publish mutations even after a timed-out command. A file search
// never reopens a directory to repair the index on the read path.
func (self *HarnessCall) rescanContainerFiles(owner HarnessContainer) error {
	if self.workspace == nil || self.workspace.container == nil {
		return nil
	}
	if !self.workspace.container.belongsTo(owner) {
		return ErrHarnessContainerUnavailable
	}
	return self.workspace.rescanNames(".")
}
