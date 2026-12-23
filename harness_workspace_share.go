//go:build !ios_extension && !sidecar_http

// A reader, or a child explicitly launched in the shared workspace,
// holds a reference until its own cleanup completes. Closing a child must
// never remove a parent's work or the work of another live reader.

package sidecar

import (
	"context"
	"sync"
)

// Shared storage outlives each individual agent using it.
type harnessWorkspaceRef struct {
	storage   *harnessHostLease
	keyQueue  harnessKeyQueue
	stateLock sync.Mutex
	workspace *harnessWorkspace
	owners    int
	finish    func() error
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
	self.stateLock.Lock()
	self.owners -= 1
	last := self.owners == 0
	self.stateLock.Unlock()
	if last {
		defer self.storage.close()
		if self.finish != nil {
			return self.finish()
		}
		return self.workspace.Remove()
	}
	return nil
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
	return &harnessWorkspaceRef{workspace: workspace, owners: 1}, nil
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
