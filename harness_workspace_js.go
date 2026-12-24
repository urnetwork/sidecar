//go:build js && !sidecar_http && !ios_extension

// The browser's workspace (DESIGN-COMPUTE §7.5: memory under the 64 MiB cap, an OPFS spill Later; HARN-M13-04): on the
// js legs, ur.io's page Worker's among them (sidecar_page), a local agent's workspace is a harnessMemoryWorkspace
// (harness_workspace_memory.go), under HarnessSettings.WorkspaceBrowserByteCount, and the file tools, read, write, edit,
// ls, grep and find, work over it as they work over the desktop's directory, by the same path rules.

package sidecar

import (
	"context"
	"io/fs"
)

// The workspace on this leg: memory.
type harnessWorkspace = harnessMemoryWorkspace

// A local agent's cap on this leg: the browser's, whatever the Harness was given for a desktop.
func harnessLegWorkspaceByteCount(settings *HarnessSettings) int64 {
	return settings.WorkspaceBrowserByteCount
}

// A fresh workspace in memory, under args' cap; the parent directory is unread, since the browser has none.
func newHarnessWorkspace(args *harnessWorkspaceArgs) (*harnessWorkspace, error) {
	return newHarnessMemoryWorkspace(args), nil
}

// A workspace a run left is gone with the page it was in.
func takeHarnessWorkspace(args *harnessWorkspaceArgs, name string) (*harnessWorkspace, error) {
	return nil, fs.ErrNotExist
}

// Nothing stands from a page before this one.
func (self *Harness) sweepWorkspaces(ctx context.Context) {}

// See sweepWorkspaces.
func (self *Harness) sweepWorkspacesOf(ctx context.Context, erasedOnly bool) bool { return true }

// One name for all, so that a run's record says it had a workspace.
func (self *harnessMemoryWorkspace) folderName() string {
	return "memory"
}

// Whether nothing stands in it but its root.
func (self *harnessMemoryWorkspace) empty() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.entries) <= 1
}

// The workspace is memory, so it is gone whichever way it is left.
func (self *harnessMemoryWorkspace) closeWorkspace(remove bool) error {
	return self.Remove()
}

// The browser has no on-disk worktrees.
func (self *harnessAgent) closeThreadWorkspace(outcome harnessCloseOutcome) error {
	return self.workspace.Remove()
}

// Nothing of a workspace stays that could be erased later.
func (self *Harness) workspaceErased(workspace *harnessWorkspace) bool { return false }

// The browser has no bundled repository to connect.
func (self *harnessAgent) threadScanEvs() ThreadScanEvs { return nil }

// The browser has no agents' namespace.
func (self *HarnessCall) rescanContainerFiles(HarnessContainer) error { return nil }
