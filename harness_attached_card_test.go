//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
)

// Each step of a run is told by an id and by what the sender asked beside its
// line, and the host's own "still working" says nothing over the session's words.
func TestAttachedCardFacts(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	reader := testAttachedVault(t, env.phone)
	sent, err := reader.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session",
		Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"})
	if err != nil {
		t.Fatal(err)
	}
	after := func(run *AgentAttachedRun) *attachedCard {
		t.Helper()
		prepared, err := env.laptop.prepareSend(ctx, &AgentSendArgs{From: "fix", To: env.me.Name, Thread: sent.Message.Thread, ThreadRepoId: sent.RepoId}, false, AgentMessageKindRun)
		if err != nil {
			t.Fatal(err)
		}
		prepared.message.Run = run
		id, err := NewAgentMessageId()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.laptop.landPrepared(ctx, prepared, id); err != nil {
			t.Fatal(err)
		}
		thread, err := reader.agents.Thread(ctx, sent.RepoId, sent.Message.Thread)
		if err != nil {
			t.Fatal(err)
		}
		card, err := reader.card(ctx, thread, nil)
		if err != nil {
			t.Fatal(err)
		}
		return card
	}
	words := func(text string) *string { return &text }

	card := after(&AgentAttachedRun{Op: "queued", Device: "laptop", Label: "project", Place: 1})
	if card.ReasonId != attachedReasonSessionTurn || card.Reason == "" || card.Model != "harness/claude/claude-opus-5-5" ||
		card.Effort != "max" || card.Task != "read" {
		t.Error("queued", card.ReasonId, card.Reason, card.Model, card.Effort, card.Task)
	}
	if card = after(&AgentAttachedRun{Op: "started", Path: "hook"}); card.State != "started" || card.ReasonId != "" {
		t.Error("started", card.State, card.ReasonId)
	}
	if card = after(&AgentAttachedRun{Op: "progress", State: "working", Text: words(attachedStillWorking)}); card.LastWords != "" {
		t.Error("the host's own words are the session's", card.LastWords)
	}
	after(&AgentAttachedRun{Op: "progress", State: "working", Tool: "bash", Text: words("12 of 40 files read")})
	if card = after(&AgentAttachedRun{Op: "progress", State: "working", Text: words(attachedStillWorking)}); card.Tool != "bash" || card.LastWords != "12 of 40 files read" {
		t.Error("still working", card.Tool, card.LastWords)
	}
	if card = after(&AgentAttachedRun{Op: "refused", Code: "model_refused", Reason: "TEE only is on."}); card.State != "failed" ||
		card.Code != "model_refused" || card.Reason != "model_refused: TEE only is on." {
		t.Error("refused", card.State, card.Code, card.Reason)
	}
}
