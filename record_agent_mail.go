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
	agentMailOnceHeading = "Send only this message.\n"
	// After agentMailOnceHeading, where a yes also approves who is new on the mail (owner decision 1750). An unlock of the
	// asking computer leaves nothing behind (approval_unlock.go), so the line names the approvals that do.
	agentMailKeepsLine      = "Approved on a device other than the agent's or with a presence key, this also lets later mail go to its recipients outside your network without asking you, until you remove them.\n"
	agentMailSessionHeading = "Send allows later mail in this session to members and approved recipients until the agent reads untrusted content. Choose Send only this one to limit approval to this message.\n"
)

// A versioned complete draft, distinct from submitted mail and old templates.
func agentMailAction(action *protocol.CanonicalAction) bool {
	return SidecarActionKind(action.GetKind()) == SidecarActionMail && action.GetVersion() == canonicalActionVersionAgentMail
}

// Whether a yes to a mail's action may approve its recipients from now on: an agent's only where its card said so, in the
// text that the decision signs. So no yes to one message alone can be made into a record later.
func agentMailKeepsRecipients(action *protocol.CanonicalAction) bool {
	return !agentMailAction(action) || strings.HasPrefix(action.GetPreview(), agentMailOnceHeading+agentMailKeepsLine)
}

// Only this exact choice accepts a signed selection for later messages.
func agentMailSessionOffered(action *protocol.CanonicalAction) bool {
	return agentMailAction(action) && strings.HasPrefix(action.GetPreview(), agentMailSessionHeading)
}
