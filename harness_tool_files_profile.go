//go:build !ios_extension && !sidecar_http && (!linux || (!ur_enclave && !sidecar_testhooks) || android || sdk_mobile_bind)

package sidecar

import "context"

// Other builds have no access to the measured container's private root.
func harnessFileProfiles() []HarnessProfile {
	return []HarnessProfile{HarnessProfileLocal}
}

// Keep the original tool and its optional interfaces for local agents.
func harnessProfileFileTool(_ *Harness, tool HarnessTool) HarnessTool { return tool }

// A desktop, phone or page uses only its own workspace.
func (self *Harness) agentWorkspace(context.Context) (*harnessWorkspace, error) {
	return self.watchedWorkspace(newHarnessWorkspace(self.workspaceArgs()))
}
