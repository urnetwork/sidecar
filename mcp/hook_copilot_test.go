//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestCopilotDesignHookEventsStayUnbound(t *testing.T) {
	var fixture struct {
		Harness              string `json:"harness"`
		Recorded             string `json:"recorded"`
		DesignRelease        string `json:"design_release"`
		HookConfigVersion    int    `json:"hook_config_version"`
		TranscriptDocumented bool   `json:"transcript_documented"`
		Events               []struct {
			Name    string          `json:"name"`
			Payload json.RawMessage `json:"payload"`
		} `json:"events"`
	}
	readConformanceJson(t, filepath.Join("..", "testdata", "harness", "copilot", "design-manifest.json"), &fixture)
	if fixture.Harness != "copilot" || fixture.Recorded != "design" || fixture.DesignRelease != "1.0.118" || fixture.HookConfigVersion != 1 || fixture.TranscriptDocumented {
		t.Fatal("the Copilot CLI manifest must represent the design and its missing transcript")
	}
	adapter := &copilotHookAdapter{}
	if adapter.Harness() != fixture.Harness || adapter.Version() != 1 || !adapter.ReportsSessionStart() {
		t.Fatal("the design-stage adapter reports the wrong identity or version")
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	events := []string{}
	for _, entry := range fixture.Events {
		events = append(events, entry.Name)
		if event, err := adapter.Parse(entry.Payload, ingest); event != nil || !errors.Is(err, ErrHookPayload) || !strings.HasSuffix(err.Error(), "event and session binding schema") {
			t.Fatalf("%s produced a bound event or unexpected error: %+v, %v", entry.Name, event, err)
		}
	}
	if !slices.Equal(events, copilotHookEvents) {
		t.Fatalf("the design manifest names %q instead of %q", events, copilotHookEvents)
	}
	permission := &HookEvent{
		Harness:      "copilot",
		HarnessEvent: "permissionRequest",
		Kind:         HookEventPermissionRequest,
		ToolServer:   urMcpServerName,
		ToolName:     "dns_set",
	}
	if harnessAskingEvent(permission) || HookAnswerFor(permission) != nil {
		t.Fatal("a named Copilot CLI event produced approval evidence or a hook answer")
	}
	preTool := *permission
	preTool.HarnessEvent = "preToolUse"
	preTool.Kind = HookEventPreToolUse
	if harnessAskingEvent(&preTool) || HookAnswerFor(&preTool) != nil {
		t.Fatal("an unqualified Copilot CLI hook produced approval evidence or a hook answer")
	}
}

func TestCopilotHookRejectsUndocumentedBindingsAndMalformedInput(t *testing.T) {
	adapter := &copilotHookAdapter{}
	for _, test := range []struct {
		payload string
		want    string
	}{
		{payload: `{"sessionId":"private-fixture","hookEventName":"permissionRequest","toolName":"mcp__ur__dns_set"}`, want: "event and session binding schema"},
		{payload: `{"session_id":"private-fixture","hook_event_name":"PermissionRequest","transcript_path":"/fixture/transcript"}`, want: "event and session binding schema"},
		{payload: `{"sessionId":"private-fixture","sessionId":"foreign-fixture","toolName":"mcp__ur__dns_set"}`, want: "event and session binding schema"},
		{payload: `{"sessionId":"private-fixture"`, want: "json"},
		{payload: `{/*fixture*/}`, want: "json"},
		{payload: `[]`, want: "json object"},
		{payload: `null`, want: "json object"},
		{payload: `{"fixture":{"nested":{}}}`, want: "json object"},
		{payload: strings.Repeat(" ", 129) + `{}`, want: "payload size"},
	} {
		ingest := sidecar.DefaultSidecarSettings().Ingest
		ingest.HarnessConfigDepthCount = 2
		ingest.PayloadByteCount = 129
		event, err := adapter.Parse([]byte(test.payload), ingest)
		if event != nil || !errors.Is(err, ErrHookPayload) || !strings.HasSuffix(err.Error(), test.want) || strings.Contains(err.Error(), "private-fixture") {
			t.Errorf("expected a redacted %s refusal, got %+v, %v", test.want, event, err)
		}
	}
}
