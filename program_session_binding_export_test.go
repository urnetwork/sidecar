//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// Lets the signed-stream fixture compare the private projection to the actual direct record reference.
func (self *ProgramStore) ProgramRunBindingMatchesForTest(ctx context.Context, runId, programId, agentId Id,
	rootType SessionNodeType, root *RecordEntryRef) (bool, error) {
	binding, err := self.programRunBinding(ctx, runId)
	if err != nil || binding == nil {
		return false, err
	}
	return *binding == (programRunBinding{
		programId: programId, agentId: agentId, rootType: rootType,
		rootEntry: root.EntryId, rootLeaf: root.Leaf,
	}), nil
}

// What both ends of a link hold a remote child's parent to (QD-2074), read here as the parent's own device reads it.
func (self *ProgramStore) CheckChildPromptForTest(ctx context.Context, programId Id, name string, runId, agentId Id) error {
	version, err := self.Get(ctx, programId)
	if err != nil {
		return err
	}
	peer := self.record.writer.sidecarId
	if !childPromptVersion(version, programId, peer, AgentName(name)) {
		return ErrProgramInvalid
	}
	return self.childPromptRoot(ctx, version, peer, HarnessRunOrigin(runId, agentId, false))
}
