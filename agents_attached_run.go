//go:build !ios_extension && !sidecar_http

// A kind run message in the attached session's inbox (§7.12, §20.7). Its id is the
// prompt id when it carries a prompt. The enclosing thread id is the run id.
// Parsing verifies the shape only. The push, current admission and the request
// that opened this thread decide who may act on it.

package sidecar

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
)

const AgentMessageKindRun AgentMessageKind = "run"

// A closed set of members per operation, including when a value is false, zero,
// empty or null. The outer message keeps its own extensible v1 grammar.
type AgentAttachedRun struct {
	Op         string             `json:"op"`
	Model      string             `json:"model,omitempty"`
	Effort     string             `json:"effort,omitempty"`
	Task       string             `json:"task,omitempty"`
	Offer      string             `json:"offer,omitempty"`
	Refs       []*agentMessageRef `json:"refs,omitempty"`
	WhenBusy   string             `json:"when_busy,omitempty"`
	Dir        string             `json:"dir,omitempty"`
	ReadOnly   bool               `json:"read_only,omitempty"`
	Program    string             `json:"program,omitempty"`
	Device     string             `json:"device,omitempty"`
	Label      string             `json:"label,omitempty"`
	Place      int                `json:"place,omitempty"`
	Path       string             `json:"path,omitempty"`
	State      string             `json:"state,omitempty"`
	Tool       string             `json:"tool,omitempty"`
	Text       *string            `json:"text,omitempty"`
	Notice     string             `json:"notice,omitempty"`
	At         string             `json:"at,omitempty"`
	Prompt     string             `json:"prompt,omitempty"`
	Decision   string             `json:"decision,omitempty"`
	Mode       string             `json:"mode,omitempty"`
	StopReason string             `json:"stop_reason,omitempty"`
	Limit      string             `json:"limit,omitempty"`
	Code       string             `json:"code,omitempty"`
	Reason     string             `json:"reason,omitempty"`
	// whether the queued run could go to another session of its harness instead
	CanStart bool `json:"can_start,omitempty"`
}

// The operation’s own members, including the common op field.
func (self *AgentAttachedRun) accepts(field string) bool {
	if field == "op" {
		return true
	}
	switch self.Op {
	case "request":
		return slices.Contains([]string{"model", "effort", "task", "offer", "refs", "when_busy", "dir", "read_only", "program"}, field)
	case "queued":
		return field == "device" || field == "label" || field == "place" || field == "reason" || field == "can_start"
	case "started":
		return field == "path" || field == "reason"
	case "progress":
		return field == "state" || field == "tool" || field == "text" || field == "notice"
	case "prompt":
		return field == "tool" || field == "text" || field == "at"
	case "answer":
		return field == "prompt" || field == "decision"
	case "steer":
		return field == "mode" || field == "text"
	case "result":
		return field == "text" || field == "stop_reason" || field == "limit"
	case "refused":
		return field == "code" || field == "reason"
	default:
		return false
	}
}

// Apply the field grammar and settings after decoding.
func (self *AgentAttachedRun) valid(settings *SkillSettings) bool {
	word := func(value string) bool {
		return strings.TrimSpace(value) != "" && len(value) <= settings.CardFieldMaxByteCount && checkAgentMessageSubject(value, settings.CardFieldMaxByteCount) == nil
	}
	prose := func(value string) bool {
		return len(value) <= settings.BodyByteCount && !strings.ContainsRune(value, 0)
	}
	if self.Text != nil && !prose(*self.Text) {
		return false
	}
	switch self.Op {
	case "request":
		if len(self.Refs) > settings.MessageRefMaxCount {
			return false
		}
		for _, ref := range self.Refs {
			if !validAgentMessageRef(ref, settings) {
				return false
			}
		}
		if self.Program != "" {
			if _, err := parseAgentCardId(self.Program, "program", false); err != nil {
				return false
			}
		}
		sidecar, session, ok := strings.Cut(self.Offer, "/")
		_, err := parseAgentCardId(sidecar, "offer", false)
		return ok && err == nil && word(session) && !strings.Contains(session, "/") && word(self.Model) && word(self.Effort) &&
			strings.TrimSpace(self.Task) != "" && prose(self.Task) &&
			len(self.Dir) <= settings.MessageRefPathByteCount && !strings.ContainsRune(self.Dir, 0) &&
			slices.Contains([]string{"", "auto", "queue", "new_session"}, self.WhenBusy)
	case "queued":
		return word(self.Device) && word(self.Label) && 1 <= self.Place && self.Place <= settings.Attached.QueueMaxCount &&
			(self.Reason == "" || word(self.Reason))
	case "started":
		// why a new session took the run, given for that alone (§34.11)
		return word(self.Path) && (self.Reason == "") == (self.Path != AttachedNewSessionPath) && (self.Reason == "" || word(self.Reason))
	case "progress":
		return (self.State == "working" || self.State == "waiting") && (self.Tool == "" || word(self.Tool)) &&
			slices.Contains([]string{"", "cannot stop", "after the turn", "starts after the next turn"}, self.Notice)
	case "prompt":
		return word(self.Tool) && self.Text != nil && strings.TrimSpace(*self.Text) != "" && (self.At == "relay" || self.At == "session")
	case "answer":
		_, err := parseAgentMessageHex16(self.Prompt, "prompt")
		return err == nil && (self.Decision == "allow" || self.Decision == "deny")
	case "steer":
		return (self.Mode == "steer" || self.Mode == "follow_up") && self.Text != nil && strings.TrimSpace(*self.Text) != ""
	case "stop":
		return true
	case "result":
		return self.Text != nil && word(self.StopReason) && prose(self.Limit)
	case "refused":
		return word(self.Code) && strings.TrimSpace(self.Reason) != "" && prose(self.Reason)
	default:
		return false
	}
}

// A bounded path and nonzero repo id for a request-local citation.
func validAgentMessageRef(ref *agentMessageRef, settings *SkillSettings) bool {
	if ref == nil || ref.Path == "" || len(ref.Path) > settings.MessageRefPathByteCount || strings.ContainsRune(ref.Path, 0) {
		return false
	}
	_, err := parseAgentCardId(ref.Repo, "refs.repo", false)
	return err == nil
}

// Check member presence on the original bytes. A decoder into a struct alone
// would mistake another operation's empty field for an omitted field.
func parseAttachedRun(data []byte, settings *SkillSettings) (*AgentAttachedRun, error) {
	invalid := fmt.Errorf("%w: run", ErrAgentMessageInvalid)
	var envelope struct {
		Run jsontext.Value `json:"run"`
	}
	if jsonv2.Unmarshal(data, &envelope) != nil {
		return nil, invalid
	}
	run := &AgentAttachedRun{}
	if jsonv2.Unmarshal(envelope.Run, run, jsonv2.RejectUnknownMembers(true)) != nil || !run.valid(settings) {
		return nil, invalid
	}
	var members map[string]jsontext.Value
	if jsonv2.Unmarshal(envelope.Run, &members) != nil {
		return nil, invalid
	}
	for name, value := range members {
		if !run.accepts(name) || value.Kind() == 'n' || name == "when_busy" && run.WhenBusy == "" || name == "program" && run.Program == "" {
			return nil, invalid
		}
	}
	return run, nil
}
