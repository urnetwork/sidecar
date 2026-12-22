//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// The fake owns one session on one process. Every request it receives
// is already serialized. Nothing here opens a vendor socket.
type testAttachedCodex struct {
	process ProcessIdentity
	methods []string
	params  []map[string]any
	unknown bool
}

func (self *testAttachedCodex) Hosted(ctx context.Context, process ProcessIdentity, thread string) bool {
	return process == self.process && thread == "session"
}

func (self *testAttachedCodex) Exchange(ctx context.Context, data []byte) ([]byte, error) {
	var in struct {
		Id     uint64
		Method string
		Params map[string]any
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, err
	}
	self.methods = append(self.methods, in.Method)
	self.params = append(self.params, in.Params)
	result := map[string]any{}
	switch in.Method {
	case "model/list":
		result["data"] = []any{map[string]any{"id": "selected", "displayName": "Selected", "supportedReasoningEfforts": []any{map[string]string{"reasoningEffort": "ultra"}}}}
	case "turn/start":
		result["turn"] = map[string]string{"id": "local-turn"}
	case "thread/settings/update", "turn/steer", "turn/interrupt":
	default:
		return nil, errAttachedSession
	}
	if self.unknown {
		result["unknown"] = true
	}
	return json.Marshal(map[string]any{"id": in.Id, "jsonrpc": "2.0", "result": result})
}

// Reject unsupported and foreign sessions before a task is consumed.
// Restore the session's own model even when this run hits a plan limit.
func TestAttachedCodexAppServer(t *testing.T) {
	ctx := t.Context()
	row := testAttachedSession()
	row.Harness = "codex"
	row.Version = "0.172.0"
	row.Path = "app-server"
	row.Models = []*attachedModel{{Id: "selected", Name: "Selected", By: "turn", Efforts: []string{"ultra"}}}
	d := testAttachedDispatchFor(t, row)
	process := ProcessIdentity{Pid: 13, StartMillis: 42}
	d.relay.Process = process
	link := &testAttachedCodex{process: process}
	hook := &AttachedHarnessHook{NetworkId: d.relay.NetworkId, Session: "another", Process: process, Binary: "codex", Model: "original", Effort: "medium"}
	if _, err := d.host.CodexThread(ctx, d.relay, hook, link); err == nil {
		t.Fatal("foreign session")
	}
	hook.Session = "session"
	before, err := d.host.CodexThread(ctx, d.relay, hook, link)
	if err != nil {
		t.Fatal(err)
	}
	d.session.registration = NewId()
	if models, err := before.Models(ctx, true); err == nil || models != nil || len(link.methods) != 0 {
		t.Fatal("an earlier registration used the same app-server thread")
	}
	if err := before.Start(ctx); err == nil || len(link.methods) != 0 {
		t.Fatal("the previous registration consumed a start")
	}
	app, err := d.host.CodexThread(ctx, d.relay, hook, link)
	if err != nil {
		t.Fatal(err)
	}
	if models, err := app.Models(ctx, false); err != nil || models != nil || len(link.methods) != 0 {
		t.Fatal("no restoration")
	}
	link.unknown = true
	if models, err := app.Models(ctx, true); err == nil || models != nil {
		t.Fatal("unknown protocol")
	}
	link.unknown = false
	models, err := app.Models(ctx, true)
	if err != nil || len(models) != 1 || models[0].Id != "selected" || !slices.Equal(models[0].Efforts, []string{"ultra"}) {
		t.Fatal(models, err)
	}
	if err := d.local.publish(ctx, "laptop", []*attachedSession{row}); err != nil {
		t.Fatal(err)
	}
	if err := app.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := app.Start(ctx); err == nil {
		t.Fatal("second delivery")
	}
	if link.params[2]["model"] != "selected" || link.params[2]["effort"] != "ultra" || link.params[2]["threadId"] != "session" {
		t.Fatal(link.params)
	}
	peer := &testAttachedApproval{}
	if err := app.Approval(ctx, peer, 1, "session", "local-turn", "mcp/tool", "independent outward action"); err == nil || peer.answered != "" {
		t.Fatal("outward override")
	}
	const approval = "item/fileChange/requestApproval"
	// Wait for the published prompt, the K-38 deadline and its first refresh.
	// Only the registered refresh observes the signed denial.
	clock := newHarnessTestClock()
	clock.now = d.host.clock.Now()
	d.host.clock = clock
	pending, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resolved := make(chan error, 1)
	go func() {
		resolved <- app.Approval(pending, peer, 1, "session", "local-turn", approval, "file edit")
	}()
	if err := clock.AwaitTimers(pending, 2); err != nil {
		t.Fatal("permission deadline and refresh", err)
	}
	card := d.card(t)
	if card.Prompt == nil || !card.Prompt.Relayed {
		t.Fatal("no live prompt")
	}
	if _, err := d.sender.postPerson(pending, "", card, &AgentAttachedRun{Op: "answer", Prompt: card.Prompt.Id, Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(d.local.agents.settings.WatchPassMinInterval)
	select {
	case err := <-resolved:
		if err != nil || peer.answered != "deny" || clock.TimerCount() != 0 {
			t.Fatal("permission answer or pending timer", peer, err, clock.TimerCount())
		}
	case <-pending.Done():
		t.Fatal("permission answer not delivered", pending.Err())
	}
	if err := app.Approval(ctx, peer, 1, "session", "local-turn", approval, "another"); err == nil {
		t.Fatal("prompt reused")
	}
	text := "review"
	if _, err := d.sender.postPerson(ctx, "", d.card(t), &AgentAttachedRun{Op: "steer", Mode: "steer", Text: &text}); err != nil {
		t.Fatal(err)
	}
	if err := app.Control(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.sender.postPerson(ctx, "", d.card(t), &AgentAttachedRun{Op: "stop"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Control(ctx); err != nil {
		t.Fatal(err)
	}
	if err := app.Changed(ctx, "another", "local-turn", "item/agentMessage/delta", "private"); err == nil {
		t.Fatal("foreign event")
	}
	for _, event := range [][2]string{{"item/agentMessage/delta", "answer"}, {"usageLimitExceeded", ""}, {"thread/status/changed", "idle"}} {
		if err := app.Changed(ctx, "session", "local-turn", event[0], event[1]); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(link.methods, []string{"model/list", "model/list", "turn/start", "turn/steer", "turn/interrupt", "thread/settings/update"}) || link.params[3]["expectedTurnId"] != "local-turn" || link.params[4]["turnId"] != "local-turn" || link.params[5]["model"] != "original" || link.params[5]["effort"] != "medium" || !d.card(t).finished() {
		t.Fatal(link.methods, link.params)
	}
}

// A terminal choice can race a relayed choice. Only the winner may
// consume this request and the local fake records exactly one answer.
type testAttachedApproval struct {
	answered string
}

func (self *testAttachedApproval) Pending(ctx context.Context, id uint64, thread, turn string) bool {
	return id == 1 && thread == "session" && turn == "local-turn" && self.answered == ""
}

func (self *testAttachedApproval) Resolve(ctx context.Context, id uint64, thread, turn, answer string) bool {
	if !self.Pending(ctx, id, thread, turn) {
		return false
	}
	self.answered = answer
	return true
}
