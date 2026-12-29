//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// Where an agent starting now gets its folder: in the device's own state where its store is on the disk, else where the
// app's host or the args say (DESIGN-COMPUTE §7.5, owner decision 1169). A case reads there what a person sees in the
// folder. The directory itself stands only once the first agent has had one.
func (self *Harness) WorkspaceParentForTest() string {
	return self.workspaceArgs().parent()
}
