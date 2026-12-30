//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// Where an agent starting now makes its workspace, for a test that puts a person's files in one: the device's own state,
// and where the instance has none, the host's directory (HarnessArgs.WorkspaceState).
func (self *Harness) WorkspaceParentForTest() string {
	return self.workspaceArgs().parent()
}

// The folder an open agent works in on this device, "" for an agent that isn't open or has none here.
func (self *Harness) AgentWorkspaceForTest(agentId Id) string {
	agent := func() *harnessAgent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.agents[agentId]
	}()
	if agent == nil || agent.workspace == nil {
		return ""
	}
	return agent.workspace.HostPath()
}
