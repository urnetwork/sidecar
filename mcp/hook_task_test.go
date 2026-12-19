//go:build !js && !ios && !android && !sdk_mobile_bind

// These invented local exchanges test the adapters. They say nothing
// about live conformance of a release.

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Parse through the harness's actual hook reader. Neither a second
// session nor an earlier version of the local client gets an answer.
func TestAttachedHookEndOfTurn(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, harness := range []string{"codex", "claude", "gemini", "grok", "agy", "copilot"} {
		var trace struct {
			Event  json.RawMessage   `json:"event"`
			Answer map[string]string `json:"answer"`
		}
		data, err := os.ReadFile(filepath.Join("..", "testdata", "harness", "attached", harness, "fake-turn.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &trace); err != nil {
			t.Fatal(err)
		}
		adapter, ok := HookAdapterFor(harness)
		if !ok {
			t.Fatal("unregistered hook")
		}
		event, err := adapter.Parse(trace.Event, ingest)
		if err != nil {
			t.Fatal(err)
		}
		reply := &HookTaskReply{Version: 1, Session: "fake-session", Kind: "task", Text: "local synthetic task"}
		expected, _ := json.Marshal(trace.Answer)
		if got := reply.Answer(event, ingest.PayloadByteCount); string(got) != string(expected) {
			t.Fatalf("event %+v, got %q, want %q", event, got, expected)
		}
		for _, change := range []func(*HookEvent, *HookTaskReply){
			func(event *HookEvent, _ *HookTaskReply) { event.Drifted = true },
			func(event *HookEvent, _ *HookTaskReply) { event.Unknown = true },
			func(event *HookEvent, _ *HookTaskReply) { event.HarnessEvent = "SubagentStop" },
			func(event *HookEvent, _ *HookTaskReply) { event.Kind = HookEventUserPrompt },
			func(_ *HookEvent, reply *HookTaskReply) { reply.Version = 2 },
			func(_ *HookEvent, reply *HookTaskReply) { reply.Session = "another" },
			func(_ *HookEvent, reply *HookTaskReply) { reply.Decision = "allow" },
		} {
			e, r := *event, *reply
			change(&e, &r)
			if got := r.Answer(&e, ingest.PayloadByteCount); got != nil {
				t.Fatalf("changed reply %s", got)
			}
		}
		if got := reply.Answer(event, int64(len(expected)-1)); got != nil {
			t.Fatal("truncated reply")
		}
	}
}

// The daemon rejects incompatible opt-ins before consulting an offer.
// Old acknowledgements and plain waits have no implicit event payload.
func TestAttachedHookSeparateModes(t *testing.T) {
	server := &McpServer{}
	handler := server.DaemonMethods()[0].Handler
	for _, payload := range []string{
		`{"attached":{"version":0,"wait":true}}`,
		`{"attached":{"version":1,"sidecar":true,"wait":true}}`,
		`{"attached":{"version":2,"wait":true}}`,
		`{"attached":{"version":2,"wait":true,"sidecar":true}}`,
		`{"attached":{"version":2,"wait":false,"sidecar":true}}`,
		`{"attached":{"version":2,"sidecar":true},"payload":{},"byte_count":2}`,
		`{"attached":{"version":2,"sidecar":true,"session":"a/b"}}`,
		`{"attached":{"version":2,"sidecar":true,"decision":"allow"}}`,

		`{"attached":{"version":1,"wait":true},"payload":{}}`,
		`{"attached":{"version":1,"wait":true},"byte_count":2}`,
		`{"attached":{"version":1,"wait":true,"session":"x/y"}}`,
		`{"attached":{"version":1,"wait":true,"allow":true}}`,
		`{"attached":{"version":1,"wait":true,"version":1}}`,
		`{"attached":{"version":1},"oversize":true,"byte_count":2}`,
		`{"attached":{"version":1,"session":"ours"},"payload":{},"byte_count":2}`,
	} {
		answer, err := handler(t.Context(), &sidecar.DaemonCall{Params: json.RawMessage(payload)})
		if err == nil || answer != nil {
			t.Fatalf("accepted %s", payload)
		}
	}
	if !(&HookEventParams{Attached: &HookTaskRequest{Version: 2, Sidecar: true}}).validTask() || !(&HookEventParams{}).validTask() || !(&HookEventParams{Attached: &HookTaskRequest{Version: 1, Wait: true}}).validTask() ||
		!(&HookEventParams{Payload: json.RawMessage("{}"), ByteCount: 2, Attached: &HookTaskRequest{Version: 1}}).validTask() {
		t.Fatal("ordinary forms refused")
	}
}

// No task reply overrides an outward permission check or grants standing access.
func TestAttachedHookSingleDecision(t *testing.T) {
	e := &HookEvent{SessionId: "ours", Harness: "claude", Kind: HookEventPermissionRequest}
	r := &HookTaskReply{Version: 1, Session: e.SessionId, Kind: "permission", Decision: "allow"}
	if got := string(r.Answer(e, 1000)); got != `{"hookSpecificOutput":{"decision":{"behavior":"allow"},"hookEventName":"PermissionRequest"}}` {
		t.Fatalf("permission %s", got)
	}
	r.Decision = "always allow"
	if r.Answer(e, 1000) != nil {
		t.Fatal("standing answer")
	}
	r.Decision = "deny"
	e.ToolServer = urMcpServerName
	if r.Answer(e, 1000) != nil {
		t.Fatal("outward tool")
	}
	e.ToolServer = ""
	e.Harness = "gemini"
	if r.Answer(e, 1000) != nil {
		t.Fatal("non-relay hook")
	}
}

// A detached shell's exit is a notification, never a permission result.
func TestAttachedNotification(t *testing.T) {
	event := &HookEvent{Kind: HookEventNotification, Harness: "copilot", HarnessEvent: "notification", SessionId: "owner"}
	reply := &HookTaskReply{Version: 1, Session: "owner", Kind: "notification", Text: "review only"}
	if answer := string(reply.Answer(event, 1024)); answer != "{\"additionalContext\":\"review only\"}" {
		t.Fatal(answer)
	}
	event.HarnessEvent = "permissionRequest"
	if reply.Answer(event, 1024) != nil {
		t.Fatal("notification reached a prompt")
	}
}

// A daemon connection can renew a bounded poll but cannot switch relay,
// version or session. Even a matching conversation on a new process is
// different, and an uncertain result makes further requests unusable.
func TestAttachedWatchConnection(t *testing.T) {
	bindings := &mcpAttachedBindings{}
	relay := &sidecar.AttachedHarnessRelay{Binary: "grok"}
	request := &HookTaskRequest{Version: 1, Wait: true}
	done := make(chan struct{})
	defer close(done)
	first, err := bindings.claimWatch(done, relay, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("two active waits")
	}
	bindings.finishWatch(first, &sidecar.AttachedHarnessWatch{}, &HookTaskReply{Version: 1, Session: "one", Kind: "timeout"})
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("missing session")
	}
	request.Session = "one"
	replacement := *relay
	if _, err := bindings.claimWatch(done, &replacement, request); err == nil {
		t.Fatal("inherited another process")
	}
	second, err := bindings.claimWatch(done, relay, request)
	if err != nil || second != first {
		t.Fatal("failed to renew", err)
	}
	bindings.finishWatch(second, nil, nil)
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("retried an uncertain result")
	}
	other := make(chan struct{})
	defer close(other)
	if _, err := bindings.claimWatch(other, &sidecar.AttachedHarnessRelay{Binary: "agy"}, &HookTaskRequest{Version: 2, Sidecar: true}); err == nil {
		t.Fatal("no trusted process owner")
	}
}
