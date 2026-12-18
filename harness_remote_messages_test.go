//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// A management viewer may read only the recorded text blocks, never
// image bytes, tool arguments, model reasoning, raw credentials or errors.
func TestHarnessRemoteTextProjection(t *testing.T) {
	redactor, err := NewRedactor(bytes.NewReader(bytes.Repeat([]byte{7}, 128)))
	if err != nil {
		t.Fatal(err)
	}
	secret := "a-very-private-credential-used-only-for-this-local-test"
	secrets := NewSecretMatcher([][]byte{[]byte(secret)}, DefaultSecretMatchSettings())
	ask := NewHarnessPiUserMessage("review", []*HarnessPiBlock{NewHarnessPiImageBlock([]byte("private"), "image/png")}, 12)
	user := harnessRemoteText(ask, redactor, secrets)
	if user == nil || user.Text() != "review" || len(user.Blocks()) != 1 || user.Role() != HarnessPiRoleUser {
		t.Fatal("user projection")
	}
	answer := NewHarnessPiAssistantMessage(&HarnessPiAssistant{
		Content:      []*HarnessPiBlock{NewHarnessPiThinkingBlock("private thoughts"), NewHarnessPiTextBlock("check"), NewHarnessPiToolCallBlock(&HarnessPiToolCall{Name: "read", Id: "id", Arguments: json.RawMessage(`{"private":true}`)})},
		ErrorMessage: "private error", TimestampMs: 22})
	clean := harnessRemoteText(answer, redactor, secrets)
	raw, err := json.Marshal(clean)
	if err != nil || clean == nil || clean.Text() != "check" || clean.Role() != HarnessPiRoleAssistant || len(clean.Blocks()) != 1 || strings.Contains(string(raw), "private") {
		t.Fatal("assistant projection")
	}
	original := NewHarnessPiUserMessage(secret, nil, 91)
	if harnessRemoteText(original, redactor, secrets).Text() != "[redacted]" || harnessRemoteText(original, redactor, nil) != nil || harnessRemoteText(original, nil, secrets) != nil {
		t.Fatal("secret input released")
	}
	result := NewHarnessPiToolResultMessage("id", "read", []*HarnessPiBlock{NewHarnessPiTextBlock("private")}, nil, false, 1)
	if harnessRemoteText(result, redactor, secrets) != nil {
		t.Fatal("tool result released")
	}
}

// Neither the requested management grant nor an extra selector can
// disclose another member's conversation, name or newest summary.
func TestHarnessRemoteMessagesRequested(t *testing.T) {
	id := NewId()
	command := NewHarnessRpcCommand(NewId().String(), HarnessRpcGetMessages)
	if err := command.SetField("agent", id.String()); err != nil {
		t.Fatal(err)
	}
	if _, ok := harnessManageCommand(command, true); ok {
		t.Fatal("requested management could read messages")
	}
	if selected, ok := harnessManageCommand(command, false); !ok || selected != id {
		t.Fatal("sponsor selection")
	}
	if err := command.SetField("run", NewId().String()); err != nil {
		t.Fatal(err)
	}
	if _, ok := harnessManageCommand(command, false); ok {
		t.Fatal("extra selector")
	}
	row := harnessRequestedAgent(HarnessManageAgent{Id: id, Name: "private", Status: AgentStateIdle, Summary: &HarnessManageSummary{Text: "private"}})
	if row.Id != id || row.Name != "" || row.Summary != nil {
		t.Fatal("summary leaked")
	}
}
