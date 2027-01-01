// The scope choice is part of the complete preview and the signed
// decision. A device that knows only the earlier mail format cannot
// silently turn a one-message approval into a session approval.

package sidecar

import (
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// These fixed lines precede all content supplied by an agent.
const (
	agentMailOnceHeading    = "Send only this message.\n"
	agentMailSessionHeading = "Send allows later mail in this session to members and approved recipients until the agent reads untrusted content. Choose Send only this one to limit approval to this message.\n"
)

// A versioned complete draft, distinct from submitted mail and old templates.
func agentMailAction(action *protocol.CanonicalAction) bool {
	return SidecarActionKind(action.GetKind()) == SidecarActionMail && action.GetVersion() == canonicalActionVersionAgentMail
}

// Only this exact choice accepts a signed selection for later messages.
func agentMailSessionOffered(action *protocol.CanonicalAction) bool {
	return agentMailAction(action) && strings.HasPrefix(action.GetPreview(), agentMailSessionHeading)
}
