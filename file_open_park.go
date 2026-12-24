//go:build !ios_extension && !sidecar_http

// Editor waits use the normal parked call path. They never allocate an
// approval, spend an approval, or hold a workspace key while waiting.
package sidecar

import (
	"context"
	"errors"
)

// A single interval of editing. A subsequent interval has its own
// release signal, with the first wait's deadline retained.
type fileHoldWait struct {
	editors  *fileEditors
	released <-chan struct{}
	// workspace-relative
	path   string
	reason string
}

// Reject a consequential call while it would cross a person's edit.
var errFileInUse = errors.New("in_use: the person is editing this file")

// A network may expose only its own current editor registry. The
// ordinary tool policy and credential checks still apply on every call.
type fileEditingNetwork interface {
	harnessDesignNetwork
	activeFileEdits() *fileEditors
}

// Avoid creating an editor registry on a network with no open files.
func (self *harnessSidecarNetwork) activeFileEdits() *fileEditors {
	if self == nil || self.sidecar == nil {
		return nil
	}
	current, _ := self.sidecar.fileEditors.Load().(*fileEditors)
	return current
}

// Check after the tool's normal profile and tier checks and before any
// irreversible action. Only an authorized call may learn of an edit.
func (self *HarnessCall) waitForFileEdit(ctx context.Context, tool HarnessTool, args []byte) error {
	if self.agent == nil || self.agent.harness == nil {
		return nil
	}
	harness := self.agent.harness
	network, ok := harness.network.(fileEditingNetwork)
	if !ok || network == nil {
		return nil
	}
	current := network.activeFileEdits()
	if current == nil {
		return nil
	}
	identity := network.Identity()
	if identity == nil {
		return nil
	}
	var key fileHoldKey
	switch self.toolName {
	case "write", "edit":
		var target struct {
			Path string `json:"path"`
		}
		if err := harnessToolArgs(args, &target); err != nil {
			return nil
		}
		name, err := harnessWorkspacePath(target.Path)
		if err != nil || self.workspace == nil {
			return nil
		}
		key = fileHoldKey{workspace: self.workspace, path: name}
	case HarnessToolEvsWrite, HarnessToolEvsDelete:
		design, ok := tool.(*harnessDesignTool)
		if !ok {
			return nil
		}
		plan, err := harnessEvsWritePlanOf(ctx, design, network, args)
		if err != nil {
			return nil
		}
		key = fileHoldKey{repo: plan.repoId, path: plan.path}
	default:
		return nil
	}
	released := current.held(identity.SidecarId, key)
	if released == nil {
		return nil
	}
	if self.parkable == nil || !harness.parked.reserve(self) {
		return errFileInUse
	}
	return &harnessParkedError{File: &fileHoldWait{editors: current, released: released, path: key.path, reason: "the person is editing " + key.path}, NotAfter: harness.clock.Now().Add(DefaultFileEditorSettings().ParkTimeout)}
}

// A save or leave triggers a full replay. Another edit or a new gate
// can park it again. Expiry can never run the effect.
func (self *harnessParkedCalls) watchFile(ctx context.Context, entry *harnessParkedCall) bool {
	// Drop and the first wait can run on different goroutines.
	self.stateLock.Lock()
	view := entry.view
	self.stateLock.Unlock()
	if view.Outcome == HarnessParkedWithdrawn || ctx.Err() != nil {
		return true
	}
	release := entry.file.editors.announce(entry.file.released, entry.agent.Name())
	defer release()
	err := self.harness.Wait(ctx, &HarnessWait{Row: "K-102", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: entry.file.reason, Deadline: view.Expires, RunId: view.RunId, AgentId: view.AgentId, CallId: view.CallId}, entry.file.released, nil)
	if ctx.Err() != nil {
		return true
	}
	if err != nil || !self.harness.clock.Now().Before(view.Expires) {
		self.settle(ctx, entry, HarnessParkedExpired, "in_use: "+entry.file.reason)
		return true
	}
	entry.file = nil
	return self.remake(ctx, entry)
}

// Waiting for the person owns no bytes from the agent's request.
func (self *harnessParkedCalls) parkFileAgain(entry *harnessParkedCall, parked *harnessParkedError) {
	self.stateLock.Lock()
	entry.file = parked.File
	entry.dialog = nil
	entry.view.ApprovalId = Id{}
	entry.view.Row = "K-102"
	entry.view.WaitingOn = parked.File.reason
	entry.view.Need, entry.view.NeedOf = parked.need()
	if parked.NotAfter.Before(entry.view.Expires) {
		entry.view.Expires = parked.NotAfter
	}
	view := entry.view
	self.stateLock.Unlock()
	self.emit(entry.agent.id, newHarnessParkedEvent(HarnessEventCallParked, &view))
}

// K-103 holds a person's save alone, outside every agent and run.
// A host returning, a periodic recheck or shutdown ends this wait.
func (self *Sidecar) waitFileStore(ctx context.Context, ready <-chan struct{}) error {
	standalone := &Harness{clock: self.clock}
	return standalone.Wait(ctx, &HarnessWait{Row: "K-103", Cause: HarnessWaitStore, Holds: HarnessWaitHoldsSession, On: "the file store or host to return"}, ready, nil)
}
