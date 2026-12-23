//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"testing"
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

// A run that goes on writes between the views that open it. Each view that finds a body still to be read has it read,
// and the run binds once none is left.
func CheckProgramRunOpensWhileItWritesForTest(t *testing.T, record *SidecarRecord, journal *SessionJournal, store *ProgramStore) {
	t.Helper()
	ctx := t.Context()
	program, agent, run := NewId(), NewId(), NewId()
	parent := ""
	write := func(key string) {
		t.Helper()
		node := &SessionNode{Key: key, ParentKey: parent, Type: SessionNodeMessage, Item: []byte("{}")}
		if parent == "" {
			node.ProgramId = &program
		}
		batch, err := journal.Journal(ctx, &SessionRun{RunId: run, AgentId: &agent}, node)
		if err != nil || len(batch) != 1 || batch[0] == nil || batch[0].Entry == nil {
			t.Fatal("journal", err)
		}
		parent = key
		if err := record.Land(ctx, []*RecordEntryRef{batch[0].Entry}); err != nil {
			t.Fatal("land", err)
		}
	}
	write("root")
	vault, err := store.readableVault()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Reader().Sync(ctx, vault); err != nil {
		t.Fatal(err)
	}

	var binding *programRunBinding
	views := []int{}
	if err := store.viewFetched(ctx, vault, func(deferred map[[sha256.Size]byte]bool) error {
		if err := store.viewProgramRun(ctx, vault, run, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
			if root.State == RecordEntryDeferred {
				deferred[root.Leaf] = true
				return nil
			}
			var err error
			binding, err = checkedProgramRun(ctx, log, run, root.Leaf, root, entries, deferred)
			return err
		}); err != nil {
			return err
		}
		if views = append(views, len(deferred)); len(views) <= 2 {
			// the agent's next entry comes before the bodies this view named were read
			write([]string{"next", "last"}[len(views)-1])
			return record.Reader().Sync(ctx, vault)
		}
		return nil
	}); err != nil {
		t.Fatalf("a run that goes on did not open after %v bodies: %v", views, err)
	}
	if len(views) != 4 || views[0] != 1 || views[1] != 1 || views[2] != 1 || views[3] != 0 {
		t.Fatalf("the views named %v bodies to read", views)
	}
	if binding == nil || binding.programId != program || binding.agentId != agent {
		t.Fatalf("the run is bound to %+v", binding)
	}
}
