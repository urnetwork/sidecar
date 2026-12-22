//go:build !ios_extension && !sidecar_http

// A later child may share its parent's folder, where the checked first pass
// stands. What it changed there is undone when it ends without an answer
// (§35.9), so the delivery stays the last checkpoint that passed.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sync"
)

// How a child ended that its deadline cut before its answer.
const harnessChildCut = "deadline"

// One file as a later child found it and as it last left it.
type harnessChildChange struct {
	// Whether a file stood there before the child's first write.
	stood  bool
	before []byte
	after  [sha256.Size]byte
}

// The files a later child wrote in its parent's folder, by name.
type harnessChildChanges struct {
	stateLock   sync.Mutex
	nameChanges map[string]*harnessChildChange
}

// Whether this agent is a later child writing in its parent's folder.
func (self *harnessAgent) sharesDelivery() bool {
	return self.parent != nil && self.spec != nil && self.spec.laterStep && self.workspaceRef == self.parent.workspaceRef
}

// Saves what a file tool writes inside the workspace's mutation of held.
func harnessSaveFile(ctx context.Context, workspace *harnessWorkspace, held string, data []byte) error {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.agent == nil || !call.agent.sharesDelivery() {
		return workspace.writeWithMutation(held, data)
	}
	before, _, err := workspace.ReadFile(held, workspace.CapByteCount())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	stood := err == nil
	if err := workspace.writeWithMutation(held, data); err != nil {
		return err
	}
	changes := &call.agent.changes
	changes.stateLock.Lock()
	defer changes.stateLock.Unlock()
	if changes.nameChanges == nil {
		changes.nameChanges = map[string]*harnessChildChange{}
	}
	change := changes.nameChanges[held]
	if change == nil {
		change = &harnessChildChange{stood: stood, before: before}
		changes.nameChanges[held] = change
	}
	change.after = sha256.Sum256(data)
	return nil
}

// Whether the deadline stopped this run before its answer. A later answer
// that arrives after its time is cut too, since nothing later is kept then.
func (self *harnessAgent) cutShort(newMessages []*HarnessPiMessage) bool {
	if !self.deadlineSnapshot(self.harness.clock.Now()).Stopped {
		return false
	}
	self.stateLock.Lock()
	last := self.lastMessage
	self.stateLock.Unlock()
	if last == nil || len(last.ToolCalls()) != 0 {
		return true
	}
	return self.spec.laterStep && slices.ContainsFunc(newMessages, func(message *HarnessPiMessage) bool {
		return message.Role() == HarnessPiRoleAssistant
	})
}

// Ends the child's hold on what it wrote in its parent's folder. An unfinished
// child's files go to a branch of their own and then back to what they were,
// but for one that changed again since.
func (self *harnessAgent) settleChanges(ctx context.Context, finished bool) error {
	self.changes.stateLock.Lock()
	changes := self.changes.nameChanges
	self.changes.nameChanges = nil
	self.changes.stateLock.Unlock()
	if finished || len(changes) == 0 {
		return nil
	}
	names := slices.Sorted(maps.Keys(changes))
	tried := map[string][]byte{}
	for _, name := range names {
		if data, _, err := self.workspace.ReadFile(name, self.workspace.CapByteCount()); err == nil && sha256.Sum256(data) == changes[name].after {
			tried[name] = data
		}
	}
	// Without the branch the undo would lose the work, so its failure leaves the files.
	if _, err := self.journalOutputs(ctx, harnessCheckedFiles{Branch: fmt.Sprintf("ur/%s/tried/1", self.run.Id()), Files: tried}); err != nil {
		return err
	}
	failures := []error{}
	for _, name := range names {
		change := changes[name]
		failures = append(failures, self.workspace.withMutation(name, func() error {
			data, _, err := self.workspace.ReadFile(name, self.workspace.CapByteCount())
			switch {
			case errors.Is(err, fs.ErrNotExist):
				return nil
			case err != nil:
				return err
			case sha256.Sum256(data) != change.after:
				return nil
			case change.stood:
				return self.workspace.writeWithMutation(name, change.before)
			}
			return self.workspace.undoCreatedFile(name)
		}))
	}
	return errors.Join(failures...)
}
