//go:build !ios_extension && !sidecar_http

// The boundary between an external session and the member's own devices
// (§7.12). Hooks identify the session. A relay or a model can never choose
// which device, agent, network or conversation a push belongs to.

package sidecar

import (
	"errors"
	"strings"
	"time"
)

// Limits and intervals shared by a device’s attached sessions.
type AttachedHarnessSettings struct {
	// Positive duration between vault rewrites while at least one session is open.
	OfferRefresh time.Duration
	// Positive age at which a device's last offer becomes unusable.
	OfferStale time.Duration
	// Positive age at which a grey offer leaves the picker.
	OfferExpiry time.Duration
	// Positive upper bound in bytes for a device's complete vault file.
	OfferMaxByteCount int
	// Positive maximum number of waiting requests per session.
	QueueMaxCount int
	// Positive interval between routine working notices. Transitions bypass it.
	WorkingInterval time.Duration
	// Positive target message budget, with a slot reserved for the result.
	ProgressMaxCount int
	// Positive relay deadline, shorter than the 75 second hook timeout.
	PromptRelayTimeout time.Duration
	// How long after a request its device, not having answered, is said to be away.
	AwayAfter time.Duration
	// Positive bound on one session watch, including long polls.
	WatchTimeout time.Duration
	// Positive bound on a harness starting another session for a run (§34.11), its first record included: a run whose
	// session is not open by then is refused, no word of it sent.
	NewSessionOpenTimeout time.Duration
	// Positive bound on each later call to such a session's adapter, past which the run's outcome is unknown.
	NewSessionCallTimeout time.Duration
	// Positive bound on such a session's turn ending once its run was stopped, past which the session is closed.
	NewSessionStopTimeout time.Duration
}

// The offer, queue and prompt defaults of §7.12.
func DefaultAttachedHarnessSettings() *AttachedHarnessSettings {
	return &AttachedHarnessSettings{
		OfferRefresh: 30 * time.Minute, OfferStale: 75 * time.Minute, OfferExpiry: 24 * time.Hour,
		OfferMaxByteCount: 1024 * 1024, QueueMaxCount: 8, WorkingInterval: 5 * time.Minute, ProgressMaxCount: 20,
		PromptRelayTimeout: 70 * time.Second, WatchTimeout: time.Minute,
		NewSessionOpenTimeout: 30 * time.Second, NewSessionCallTimeout: 10 * time.Second,
		NewSessionStopTimeout: 30 * time.Second,
		AwayAfter:             time.Minute,
	}
}

// A live untagged, consented device is the only permitted session host and
// the only signer that can speak for the person. A revoked enclave still has
// an incarnation record, so first require its live sponsor.
func (self *agentsPlace) attachedWriter(id Id, allowAgentEnclave bool) bool {
	if id == (Id{}) || self.memberId == (Id{}) {
		return false
	}
	member, known := self.authority.MemberOf(id)
	if !known || member != self.memberId {
		return false
	}
	if _, enclave := self.authority.EnclaveOf(id); enclave {
		return allowAgentEnclave && agentsOwnEnclave(self.authority, self.memberId, id)
	}
	return self.authority.UntaggedConsented(id, self.memberId)
}

// Check the sealed sender before accepting a request or an answer.
func (self *agentsPlace) attachedSender(read *AgentMessageRead, personOnly bool) bool {
	if read == nil || !read.attachedOrigin || read.Message == nil || read.Trust == nil {
		return false
	}
	trust := read.Trust
	sender := trust.Sender
	if trust.Deposited || !trust.FromVerified || sender.SidecarId != read.SignerSidecarId || sender.MemberId != self.memberId {
		return false
	}
	if _, enclave := self.authority.EnclaveOf(sender.SidecarId); enclave && !attachedEnclaveMessage(read) {
		return false
	}
	if read.Message.From.Person {
		return trust.Class == AgentMessageTrustPerson && sender.AgentId == nil && self.attachedWriter(sender.SidecarId, false)
	}
	return !personOnly && sender.AgentId != nil && sender.Verified &&
		(trust.Class == AgentMessageTrustMemberRun || trust.Class == AgentMessageTrustUntrusted) && self.attachedWriter(sender.SidecarId, true)
}

// A missing or mismatched client never affects ordinary MCP. It only withholds offers.
func AttachedHarnessClient(binary string, clientName string) bool {
	switch binary {
	case "claude":
		return clientName == "claude-code"
	case "codex":
		return clientName == "codex-mcp-client"
	case "grok":
		key, ok := strings.CutPrefix(clientName, "grok-shell-")
		return ok && key != "" && !strings.ContainsAny(key, "/ \r\n\t")
	case "agy":
		return clientName == "antigravity-client"
	case "gemini":
		return clientName == "gemini-cli-mcp-client"
	case "copilot":
		return clientName == "copilot-cli"
	default:
		return false
	}
}

var errAttachedSession = errors.New("no_such_offer")

// The asker is not one of the person's own devices.
var errAttachedOwner = errors.New("not_own_device")

// The registered session's agent, including any suffix assigned by the card
// registry. A caller cannot substitute a different card with the same prefix.
type attachedRelay struct {
	binary     string
	agent      AgentName
	clientName string
	version    string
	networkId  Id
	sidecarId  Id
	// False after stdio closes or when the caller cannot be tied to its hooks.
	live bool
}

// Recorded by this daemon's hook pipeline on a session start.
type attachedHookSession struct {
	binary    string
	agent     AgentName
	version   string
	networkId Id
	session   string
	// A local gateway grant or a run handle makes the login ineligible.
	grant     bool
	runHandle bool
	ended     bool
}

// Bind the current relay, registered card and session reported by its own hooks.
func (self *attachedRelay) binds(place *agentsPlace, hook *attachedHookSession) bool {
	return self.live && !hook.ended && !hook.grant && !hook.runHandle &&
		self.sidecarId == place.sidecarId && place.attachedWriter(self.sidecarId, false) &&
		self.networkId != (Id{}) && self.networkId == hook.networkId && hook.session != "" &&
		self.agent != "" && self.agent == hook.agent && self.binary == hook.binary &&
		self.version != "" && (hook.version == "" || self.version == hook.version) &&
		AttachedHarnessClient(self.binary, self.clientName)
}

// The app label for a known binary. An unknown binary offers nothing.
func attachedDisplayName(binary string) string {
	switch binary {
	case "claude":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "agy":
		return "Antigravity"
	case "grok":
		return "Grok Build"
	case "gemini":
		return "Gemini CLI"
	case "copilot":
		return "GitHub Copilot CLI"
	}
	return ""
}
