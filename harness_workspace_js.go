//go:build js && !sidecar_http && !ios_extension

// The browser's workspace (DESIGN-COMPUTE §7.5: memory under the 64 MiB cap, an OPFS spill Later; HARN-M13-04): on the
// js legs, ur.io's page Worker's among them (sidecar_page), a local agent's workspace is a harnessMemoryWorkspace
// (harness_workspace_memory.go), under HarnessSettings.WorkspaceBrowserByteCount, and the file tools, read, write, edit,
// ls, grep and find, work over it as they work over the desktop's directory, by the same path rules.

package sidecar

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

// The browser has no on-disk worktrees.
func (self *harnessAgent) closeThreadWorkspace() error {
	return self.workspace.Remove()
}

// The browser has no bundled repository to connect.
func (self *harnessAgent) threadScanEvs() ThreadScanEvs { return nil }

// The browser has no agents' namespace.
func (self *HarnessCall) rescanContainerFiles(HarnessContainer) error { return nil }

// Nor its folders.
func (self *harnessMemoryWorkspace) followFolder(string) error { return nil }

// Nor a container to open again.
func (self *harnessMemoryWorkspace) again() (*harnessMemoryWorkspace, error) { return nil, nil }

// A page runs no agents' container.
func (self *harnessMemoryWorkspace) onContainer() bool { return false }

// A page's writer gets no copy of its parent's clones (harness_child_branch_js.go).
func (self *harnessMemoryWorkspace) holdsClone() (bool, error) {
	return false, nil
}
