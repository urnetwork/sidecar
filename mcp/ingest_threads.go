//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// An attached session's recorded folder and last reply (§36.8). The existing capture decides what it can
// retain and redacts first. This adapter never opens a transcript or scans a repository itself.
package mcp

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/urnetwork/sidecar"
)

// A hosted network's local Harness. A recorder without one has no device scanner.
type ingestThreadHost interface {
	Harness() (*sidecar.Harness, error)
}

var _ ingestThreadHost = (*mcpSidecarNetwork)(nil)

// Publish accepted observations in capture order. Git work and record reconciliation run on the scanner,
// independently of the one-second acknowledgement deadline of a SessionEnd hook.
func (self *Ingest) reportSessionWithLock(run *ingestRun, kind HookEventKind, reply string) {
	host, ok := run.network.(ingestThreadHost)
	if !ok {
		return
	}
	activity, ok := run.threadSessionWithLock(kind, reply)
	if !ok {
		return
	}
	harness, err := host.Harness()
	if err == nil && harness != nil {
		monitor, err := harness.ThreadMonitor()
		if err == nil && monitor.ReportSession(activity) == nil {
			return
		}
	}
	self.log.Warningf("[ingest]a connected harness session check could not be queued")
}

// Only a recorded session start supplies a folder. Stop is one run's end within the same attached session.
func (self *ingestRun) threadSessionWithLock(kind HookEventKind, reply string) (sidecar.ThreadSessionActivity, bool) {
	state := self.state
	if state.ThreadFolder == "" || state.Harness == "" || state.SessionId == "" {
		return sidecar.ThreadSessionActivity{}, false
	}
	activity := sidecar.ThreadSessionActivity{
		Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceSession, Harness: state.Harness, Session: state.SessionId, Folder: state.ThreadFolder, Model: state.Model},
		Ended:  kind == HookEventStop || kind == HookEventSessionEnd,
	}
	if kind == HookEventUserPrompt {
		activity.Reply = reply
	} else if state.Harness == claudeHookHarness || state.Harness == codexHookHarness {
		activity.LastMessage = self.threadAssistant
	}
	return activity, true
}

// The text blocks of one assistant message. A tool's input, output or reasoning cannot ask the person a question.
type ingestThreadMessage struct {
	Type    string          `json:"type"`
	Role    string          `json:"role"`
	Phase   string          `json:"phase"`
	Content json.RawMessage `json:"content"`
	Message string          `json:"message"`
}

// The answer text only. A malformed, partial or unexpected message contributes no question.
func (self *ingestThreadMessage) assistantText() string {
	if self.Role != "assistant" || self.Phase == "commentary" {
		return ""
	}
	var text string
	if json.Unmarshal(self.Content, &text) == nil {
		return text
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(self.Content, &blocks) != nil {
		return ""
	}
	parts := []string{}
	for _, part := range blocks {
		if part.Type == "text" || part.Type == "output_text" {
			parts = append(parts, part.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// Consume only framed, redacted lines the record accepted. Keep the last assistant message across batches.
// A person's next turn supersedes it, and a gap never recycles an older offer.
func ingestThreadLastMessage(harness string, lines []byte, prior string) string {
	if harness != claudeHookHarness && harness != codexHookHarness {
		return ""
	}
	for line := range bytes.Lines(lines) {
		var entry struct {
			Type    string              `json:"type"`
			Message ingestThreadMessage `json:"message"`
			Payload ingestThreadMessage `json:"payload"`
		}
		if json.Unmarshal(line, &entry) != nil {
			prior = ""
			continue
		}
		if harness == claudeHookHarness {
			switch entry.Type {
			case "assistant":
				prior = entry.Message.assistantText()
			case "user":
				prior = ""
			}
			continue
		}
		switch entry.Type {
		case "response_item":
			if entry.Payload.Type == "message" {
				prior = entry.Payload.assistantText()
			}
		case "event_msg":
			switch entry.Payload.Type {
			case "agent_message":
				if entry.Payload.Phase == "commentary" {
					prior = ""
				} else {
					prior = entry.Payload.Message
				}
			case "user_message":
				prior = ""
			}
		}
	}
	return prior
}
