//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// Check that a reviewed choice cannot change owner, relay or disclosure.
func TestAttachedReviewBinding(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	reader := testAttachedVault(t, env.phone)
	session := testAttachedSession()
	offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: session}
	view := &ComputeDisclosureView{Id: "harness:claude", Version: 1, Revision: 2, Locale: "en", Label: ComputeLabelNone, Asks: true,
		Summary: "terms", Exposed: []string{"tools"}, Private: []string{"local"}}
	choices := func(generation int64) []*AttachedModelChoice {
		t.Helper()
		list, err := attachedChoices(reader, testConfigId("network"), generation, []*attachedOffer{offer}, &ComputeDisclosureList{Disclosures: []*ComputeDisclosureView{view}})
		if err != nil || len(list) != 2 {
			t.Fatalf("choices=%v err=%v", list, err)
		}
		return list
	}
	current := choices(1)
	selection := &attachedStart{Model: "Opus 5.5", Effort: "min", On: "project"}
	match, err := selection.match(current)
	if err != nil || len(match) != 1 || match[0].Effort != "low" {
		t.Fatal("effort match", err)
	}
	selection.Effort = "max"
	selection.Model = "CLAUDE-opus 5.5"
	match, err = selection.match(current)
	if err != nil || len(match) != 1 || match[0].Effort != "max" {
		t.Fatal("family match", err)
	}
	choice := &attachedStart{Offer: match[0].Id}
	if _, err := choice.match(choices(2)); !errors.Is(err, errAttachedStale) {
		t.Fatal("another enrollment matched")
	}
	view.Revision++
	if _, err := choice.match(choices(1)); !errors.Is(err, errAttachedStale) {
		t.Fatal("another revision matched")
	}
	view.Revision--
	session.Permissions = "different"
	if _, err := choice.match(choices(1)); !errors.Is(err, errAttachedStale) {
		t.Fatal("changed permission matched")
	}
	var invalid attachedAnswer
	for _, raw := range []string{`{"allow":true,"allow":false}`, `{"local":true}`, `{"person":true}`, `{"tainted":false}`} {
		if reader.decode(json.RawMessage(raw), &invalid) == nil {
			t.Fatal("accepted caller authority")
		}
	}
}

// Drive two devices through real agent cards and create-only messages. A new
// prompt supersedes the old, and a reply must originate on the asking device.
func TestAttachedAnswerStaysWithPrompt(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	reader := testAttachedVault(t, env.phone)
	host := testAttachedVault(t, env.laptop)
	request := &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session",
		Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}
	sent, err := reader.postPerson(ctx, "fix", nil, request)
	if err != nil {
		t.Fatal(err)
	}
	id := sent.Message.Thread.String()
	reply := func(run *AgentAttachedRun) string {
		t.Helper()
		args := &AgentSendArgs{From: "fix", To: env.me.Name, Thread: sent.Message.Thread, ThreadRepoId: sent.RepoId}
		prepared, err := env.laptop.prepareSend(ctx, args, false, AgentMessageKindRun)
		if err != nil {
			t.Fatal(err)
		}
		prepared.message.Run = run
		messageId, err := NewAgentMessageId()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.laptop.landPrepared(ctx, prepared, messageId); err != nil {
			t.Fatal(err)
		}
		return messageId.String()
	}
	reply(&AgentAttachedRun{Op: "started", Path: "channel"})
	text := "Allow?"
	prompt := &AgentAttachedRun{Op: "prompt", Text: &text, Tool: "build", At: "relay"}
	previous := reply(prompt)
	before, err := reader.current(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	latest := reply(prompt)
	if _, err := reader.postPerson(ctx, "", before, &AgentAttachedRun{Op: "answer", Prompt: previous, Decision: "allow"}); !errors.Is(err, errAttachedStale) {
		t.Fatal("accepted stale snapshot", err)
	}
	if _, err := host.current(ctx, id); !errors.Is(err, errAttachedStale) {
		t.Fatal("host took sender controls", err)
	}
	card, err := reader.current(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	answer := &AgentAttachedRun{Op: "answer", Prompt: previous, Decision: "allow"}
	if _, err := reader.postPerson(ctx, "", card, answer); !errors.Is(err, errAttachedStale) {
		t.Fatal("replaced prompt took answer", err)
	}
	answer.Prompt = latest
	if _, err := reader.postPerson(ctx, "", card, answer); err != nil {
		t.Fatal(err)
	}
	card, err = reader.current(ctx, id)
	if err != nil || card.Prompt != nil {
		t.Fatal("answered prompt survived", err)
	}
	if _, err := reader.postPerson(ctx, "", card, answer); !errors.Is(err, errAttachedStale) {
		t.Fatal("duplicate answer", err)
	}
	answer.Prompt = reply(prompt)
	env.world.clock.Set(env.world.clock.Now().Add(70 * time.Second))
	card, err = reader.current(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.postPerson(ctx, "", card, answer); !errors.Is(err, errAttachedStale) {
		t.Fatal("expired prompt", err)
	}
}

// With every session closed the refusal still names who offered the model
// before, from the person's own agents alone (Q-HARN-20, BOT-6).
func TestAttachedOfferedBefore(t *testing.T) {
	agents := []*AgentListEntry{
		{Name: "docs", Harness: "copilot", Model: "claude-opus-5-5", Trusted: true},
		{Name: "fix", Harness: "claude", Model: "claude-opus-5-5", Trusted: true},
		{Name: "again", Harness: "claude", Model: "claude-opus-5-5", Trusted: true},
		{Name: "other", Harness: "codex", Model: "gpt-5.6-terra", Trusted: true},
		{Name: "stranger", Harness: "gemini", Model: "claude-opus-5-5"},
		{Name: "native", Harness: "ur", Model: "claude-opus-5-5", Trusted: true},
		{Name: "unnamed", Harness: "agy", Trusted: true},
	}
	all := func(string) bool { return true }
	for _, check := range []struct {
		model, binary string
		admits        func(string) bool
		want          []string
	}{
		{"claude-opus-5-5", "", all, []string{"Claude Code", "GitHub Copilot CLI"}},
		// a closed session leaves its model's id alone, which only Claude Code's own prefix shortens
		{"Opus 5.5", "", all, []string{"Claude Code"}},
		{"harness/claude/claude-opus-5-5", "", all, []string{"Claude Code"}},
		{"claude-opus-5-5", "copilot", all, []string{"GitHub Copilot CLI"}},
		{"claude-opus-5-5", "", func(harness string) bool { return harness != "claude" }, []string{"GitHub Copilot CLI"}},
		{"Opus 4", "", all, []string{}},
	} {
		if names := attachedOfferedBefore(agents, check.model, check.binary, check.admits); !slices.Equal(names, check.want) {
			t.Fatalf("%q of %q was offered by %q, want %q", check.model, check.binary, names, check.want)
		}
	}
}
