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

// The browser's agents have no folders.
func (self *Harness) workspacesFolder() string { return "" }

// A workspace a run left is gone with the page it was in.
func takeHarnessWorkspace(args *harnessWorkspaceArgs, name string) (*harnessWorkspace, error) {
	return nil, fs.ErrNotExist
}

// Nothing stands from a page before this one.
func (self *Harness) sweepWorkspaces(ctx context.Context) {}

// See sweepWorkspaces.
func (self *Harness) sweepWorkspacesOf(ctx context.Context, erasedOnly bool) bool { return true }

// The browser keeps no folders.
func (self *SidecarInstance) workspaceDevicesStanding(document *sidecarStateDocument, networkId Id) []string {
	return nil
}

// See workspaceGoing beside the folders: there are none here.
func (self *Harness) workspaceGoing(open *harnessOpenRun) bool { return false }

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

// Every write here publishes its own names.
func (self *harnessMemoryWorkspace) rescanNames(string) error { return nil }

// The workspace is memory, so it is gone whichever way it is left.
func (self *harnessMemoryWorkspace) closeWorkspace(remove bool) error {
	return self.Remove()
}

// Nothing outlives the page, so nobody asks whose it was.
func (self *harnessMemoryWorkspace) leftBy(session *harnessFolderSession) error {
	return nil
}

// The browser keeps nothing.
type harnessKept struct{}

// There is nothing to close.
func (self *harnessKept) close() {}

// See close.
func (self *harnessKept) wake(harness *Harness) {}

// The session that leaves a folder.
type harnessFolderSession struct {
	RunId   Id
	AgentId Id
	Name    string
	Tainted bool
}

// See HarnessKept: none here.
func (self *Harness) KeptFolders(ctx context.Context) (*HarnessKept, error) {
	return &HarnessKept{Folders: []*HarnessKeptFolder{}}, nil
}

// No kept folder exists to delete.
func (self *Harness) DeleteKeptFolder(ctx context.Context, name string, origin SidecarActOrigin) error {
	return ErrHarnessKeptNotFound
}

// No kept folder exists to push from.
func (self *Harness) PrepareKeptPush(ctx context.Context, name string, directory string, origin SidecarActOrigin) (*HarnessKeptPush, error) {
	return nil, ErrHarnessKeptNotFound
}

// No kept folder exists to send a push from.
func (self *Harness) SendKeptPush(ctx context.Context, name string, directory string, digest string, origin SidecarActOrigin) (*HarnessKeptPush, error) {
	return nil, ErrHarnessKeptNotFound
}

// See HarnessKept: none here.
func (self *Harness) KeptFolderCount(ctx context.Context) (int, error) {
	return 0, nil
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

// Nor its files.
func (self *harnessMemoryWorkspace) inContainer() bool { return false }

// Nor its folders.
func (self *harnessMemoryWorkspace) followFolder(string) error { return nil }

// See harnessWorkspace's: there are no links here.
func (self *harnessMemoryWorkspace) holdLinks(act func() error) error { return act() }

// Nor a container to open again.
func (self *harnessMemoryWorkspace) again() (*harnessMemoryWorkspace, error) { return nil, nil }

// A page's writer gets no copy of its parent's clones (harness_child_branch_js.go).
func (self *harnessMemoryWorkspace) copyNames() []string {
	entries, _ := self.readDir(harnessCopiesFolder)
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// Git makes no clone in a workspace that is in memory.
func (self *harnessMemoryWorkspace) holdsClone() (bool, error) {
	return false, nil
}
