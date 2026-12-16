//go:build (unix || windows) && !darwin && !linux && !ios_extension && !sidecar_http && !js

package sidecar

import "context"

const rgWalkWorkspaceLinksSupported = false

// Refuses link traversal where the workspace has no descriptor-relative link provider.
func newRgWalkWorkspaceLinkRoot(context.Context, *harnessWorkspace, int) (rgWalkLinkDirectory, error) {
	return nil, errRgWalkLinksUnsupported
}
