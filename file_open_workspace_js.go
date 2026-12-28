//go:build js && !ios_extension && !sidecar_http

// The browser's entire workspace is in memory under its own quota.
package sidecar

import "context"

// The caller already holds the mutation lock and checked the version.
func (self *fileWorkspaceTarget) write(ctx context.Context, base *fileEditorVersion, data []byte) error {
	return self.agent.workspace.writeWithMutation(base.path, data)
}

// The person has a copy of data now, outside this page.
func (self *fileWorkspaceTarget) handedOut(name string, data []byte) {
	self.agent.workspace.handedOut(name, data)
}
