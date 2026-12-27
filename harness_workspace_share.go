//go:build !ios_extension && !sidecar_http

// A reader, or a child explicitly launched in the shared workspace,
// holds a reference until its own cleanup completes. Closing a child must
// never remove a parent's work or the work of another live reader.

package sidecar

import (
	"context"
	"sync"
)

// What becomes of an agent's run, and so of its workspace, as the agent closes.
type harnessCloseOutcome int

const (
	// The person closed it, its parent did, or what ran it was done. The workspace goes once its work is saved.
	harnessRunEnds harnessCloseOutcome = iota
	// The Harness stops, or this device no longer holds the run's claim. The run stays registered for the next start,
	// and its workspace as it is.
	harnessRunStays
	// The person had the network erased from this device, so nothing of the run stays here, saved or not.
	harnessRunGone
	// The device is no longer in the network, by nobody's word here: nothing can be saved, so what isn't saved stays
	// (owner decision 1177).
	harnessRunCut
)

// Shared storage outlives each individual agent using it.
type harnessWorkspaceRef struct {
	storage   *harnessHostLease
	keyQueue  harnessKeyQueue
	stateLock sync.Mutex
	workspace *harnessWorkspace
	owners    int
	// Whether the run of an owner that closed stays registered, so the workspace does too.
	stays bool
	// Saves the work and removes the workspace, or keeps it, as the final owner's run comes to that end.
	finish func(outcome harnessCloseOutcome) error
	// Has the runs' records say that nothing was left in the workspace, which then goes: false where it has to stand. Nil
	// for one that no record names.
	leftEmpty func() bool
}

// The first owner's reference to a workspace.
func (self *Harness) newWorkspaceRef(workspace *harnessWorkspace) *harnessWorkspaceRef {
	return &harnessWorkspaceRef{workspace: workspace, owners: 1, leftEmpty: func() bool { return self.workspaceLeftEmpty(workspace.folderName()) }}
}

// Retain only a live workspace.
func (self *harnessWorkspaceRef) acquire() (*harnessWorkspaceRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.owners <= 0 {
		return nil, ErrHarnessAgentClosed
	}
	self.owners += 1
	return self, nil
}

// Remove the workspace once its final owner has closed.
func (self *harnessWorkspaceRef) release() error {
	return self.leave(harnessRunEnds)
}

// Lets go of the workspace as an owner's run comes to outcome. The final owner removes it, leaves it for the run's
// next start unless it is empty, or saves its work first, or keeps what can't be saved.
func (self *harnessWorkspaceRef) leave(outcome harnessCloseOutcome) error {
	self.stateLock.Lock()
	self.owners -= 1
	last := self.owners == 0
	self.stays = self.stays || outcome == harnessRunStays
	stays, finish := self.stays, self.finish
	self.stateLock.Unlock()
	if !last {
		return nil
	}
	defer self.storage.close()
	switch {
	case outcome == harnessRunGone:
		return self.workspace.Remove()
	case stays && outcome != harnessRunCut:
		// a container's files have no folder here
		if self.leftEmpty != nil && self.workspace.folderName() != "" && self.workspace.empty() && self.leftEmpty() {
			return self.workspace.Remove()
		}
		return self.workspace.closeWorkspace(false)
	case finish != nil:
		return finish(outcome)
	}
	return self.workspace.Remove()
}

// Implicit sharing requires a fixed read-only ceiling. Writers opt in explicitly.
func (self *Harness) workspaceFor(ctx context.Context, start *harnessAgentStart, toolSet *harnessToolSet, explicitTools []string) (*harnessWorkspaceRef, error) {
	if start.files != nil {
		return start.files.acquire()
	}
	if start.parent != nil {
		// A dynamic profile may obtain more tools later. Only a fixed ceiling
		// consisting entirely of reads can share implicitly.
		readOnly := 0 < len(explicitTools)
		for _, tool := range toolSet.tools {
			if tool.Tier() != HarnessToolTierRead {
				readOnly = false
				break
			}
		}
		if start.workspace == "shared" || readOnly {
			return start.parent.workspaceRef.acquire()
		}
	}
	workspace, err := self.agentWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	return self.newWorkspaceRef(workspace), nil
}

// A branch private to one writer, pinned to its original clone and remote.
type harnessChildBranch struct {
	directory string
	name      string
	remote    string
}

// Returned with the same trust checks as every other part of a child's answer.
type harnessChildReport struct {
	Directory string `json:"directory"`
	Branch    string `json:"branch"`
	Status    string `json:"status"`
}
