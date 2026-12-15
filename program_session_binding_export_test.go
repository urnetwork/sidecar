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
