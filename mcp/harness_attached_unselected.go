//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Why a connected harness's session offers nothing (DESIGN.md §16.7's Attached relay; owner decision 819): on a
// computer with several hosted networks whose project selects none, the session is listed nowhere, and `ur status`
// says so. The reason is the daemon's own reading of the project's `.ur` at the session's handshake, so a selection
// made later counts from the harness's next start.

package mcp

import (
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
)

// Keeps why session's project resolves to no network, nil for one that resolves. A computer that hosts none has
// nothing to choose from, and `ur status` says that itself.
func (self *mcpAttachedBindings) noteUnselected(session *McpSession, err error) {
	var refused *sidecar.DaemonNetworkError
	if !errors.As(err, &refused) || refused.Reason == "none" {
		refused = nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	session.attachedUnselected = refused
}

// One line of `ur status` for each open harness session that offers nothing for want of a
// network. The harness's name was confirmed at the handshake, and the hosted networks are this computer's own.
func (self *McpServer) AttachedRefusals() []string {
	lines := []string{}
	for _, session := range self.Sessions() {
		refused := func() *sidecar.DaemonNetworkError {
			self.attached.stateLock.Lock()
			defer self.attached.stateLock.Unlock()
			return session.attachedUnselected
		}()
		if refused == nil {
			continue
		}
		name := session.hello.Harness
		if 0 < session.hello.PeerPid {
			name = fmt.Sprintf("%s relay %d", name, session.hello.PeerPid)
		}
		lines = append(lines, fmt.Sprintf("MCP:        %s offers no models: %s. Select the network in the project's .ur, then start the harness again.",
			name, refused.Error()))
	}
	slices.Sort(lines)
	return lines
}
