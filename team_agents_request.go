//go:build !ios_extension

// What a teammate's request for a session asks, on every build that shows a pending request (record_approval_decide.go);
// team_agents_types.go has the rest of the team's sessions.

package sidecar

// What a person may do with a teammate's session.
type TeamAgentLevel string

const (
	// They see whether it works or waits.
	TeamAgentLevelLook TeamAgentLevel = "look"
	// They also give it tasks and stop it, up to a limit.
	TeamAgentLevelPrompt TeamAgentLevel = "prompt"
)

// What somebody was given of a session. Every one ends.
type TeamAgentGiven struct {
	// Names the access where it ends (TeamAgentEndArgs.GrantKey): its rule's id, in hex.
	GrantKey    string         `json:"grant_key"`
	Level       TeamAgentLevel `json:"level"`
	UntilMillis int64          `json:"until_millis"`
	// The most their work may cost, 0 at the look level.
	LimitNanoUsd uint64 `json:"limit_nano_usd,omitempty"`
}

// What a request for one of this person's sessions asks of them, as Pending approvals says it.
type TeamAgentRequestFacts struct {
	AgentId Id `json:"agent_id"`
	// The session's name on this very device, "" where it isn't open here.
	AgentName string `json:"agent_name,omitempty"`
	// The harness it is in, "" where this device doesn't know, and whether that is another maker's: then a copy of the
	// session is worked on, not it.
	HarnessName string `json:"harness_name,omitempty"`
	Copied      bool   `json:"copied,omitempty"`
	// Who asks, and on which device: the access is for that device alone.
	MemberId   Id     `json:"member_id"`
	MemberName string `json:"member_name,omitempty"`
	DeviceId   Id     `json:"device_id"`
	DeviceName string `json:"device_name,omitempty"`
	// What is asked; its GrantKey is empty.
	TeamAgentGiven
	// Untrusted text.
	Reason string `json:"reason,omitempty"`
	// What the same device has of the session already, which a yes replaces.
	Replaces *TeamAgentGiven `json:"replaces,omitempty"`
}
