//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/sha256"
)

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

// Opens run as a device that starts its remote child does, writing its next entry after each view and before the bodies
// that view named are read, and after another reader's sync that stopped halfway. Answers how many bodies each view named, and whether the run is bound to program and agent.
func (self *ProgramStore) OpenProgramRunWhileItWritesForTest(ctx context.Context, runId, programId, agentId Id, writes []func()) ([]int, bool, error) {
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, false, err
	}
	reader := self.record.Reader()
	if err := reader.Sync(ctx, vaultId); err != nil {
		return nil, false, err
	}
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		reader.logs[vaultId].complete = false
	}()
	var binding *programRunBinding
	counts := []int{}
	err = self.viewFetched(ctx, vaultId, func(deferred map[[sha256.Size]byte]bool) error {
		if err := self.viewProgramRun(ctx, vaultId, runId, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
			if root.State == RecordEntryDeferred {
				deferred[root.Leaf] = true
				return nil
			}
			var err error
			binding, err = checkedProgramRun(ctx, log, runId, root.Leaf, root, entries, deferred)
			return err
		}); err != nil {
			return err
		}
		counts = append(counts, len(deferred))
		if len(writes) < len(counts) {
			return nil
		}
		writes[len(counts)-1]()
		return reader.Sync(ctx, vaultId)
	})
	return counts, err == nil && binding != nil && binding.programId == programId && binding.agentId == agentId, err
}
