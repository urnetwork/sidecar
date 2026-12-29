//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// An ordinary stop, an acknowledgment for another request and even an
// otherwise exact receipt on a started thread do not authorize replacement.
func TestAttachedWithdrawalReceipt(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	reader := testAttachedVault(t, env.phone)
	sent, err := reader.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session", Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"})
	if err != nil {
		t.Fatal(err)
	}
	reply := func(run *AgentAttachedRun, id AgentMessageId) {
		t.Helper()
		prepared, err := env.laptop.prepareSend(ctx, &AgentSendArgs{From: "fix", To: env.me.Name, Thread: sent.Message.Thread, ThreadRepoId: sent.RepoId}, false, AgentMessageKindRun)
		if err != nil {
			t.Fatal(err)
		}
		prepared.message.Run = run
		if _, err := env.laptop.landPrepared(ctx, prepared, id); err != nil {
			t.Fatal(err)
		}
	}
	queued, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	reply(&AgentAttachedRun{Op: "queued", Device: "laptop", Label: "project", Place: 1, CanStart: true}, queued)
	card, err := reader.current(ctx, sent.Message.Thread.String())
	if err != nil || card.SwitchTo != "new_session" {
		t.Fatal("no queue switch", err)
	}
	if card.State != "queued" || card.Project != "project" || card.Position != 1 || card.Reason != "starts when that session next finishes a turn" {
		t.Fatalf("the waiting run's card reads %q %q %d %q", card.State, card.Project, card.Position, card.Reason)
	}
	opening := card.opening
	stop, err := reader.postPerson(ctx, "", card, &AgentAttachedRun{Op: "stop"})
	if err != nil || stop.Message.Id != attachedWithdrawalId(opening) {
		t.Fatal("withdraw", err)
	}
	if _, err := reader.postPerson(ctx, "", card, &AgentAttachedRun{Op: "stop"}); !errors.Is(err, errAttachedStale) {
		t.Fatal("reused pending switch", err)
	}
	receipt := attachedWithdrawalReceipt(opening, stop.Message.Id)
	text := ""
	reply(&AgentAttachedRun{Op: "result", Text: &text, StopReason: "withdrawn"}, receipt)
	if err := reader.awaitWithdrawal(ctx, opening); err != nil {
		t.Fatal("missing withdrawal proof", err)
	}
	thread, err := reader.agents.Thread(ctx, opening.RepoId, opening.Message.Thread)
	if err != nil || !thread.Closed {
		t.Fatal("open after result", err)
	}
	current, err := reader.card(ctx, thread, nil)
	if err != nil || !current.withdrawnBy(opening) {
		t.Fatal("wrong receipt", err)
	}
	for _, change := range []func(*attachedCard){
		func(c *attachedCard) { c.started = true },
		func(c *attachedCard) { c.withdrawing = false },
		func(c *attachedCard) { c.Stopped = "stopped" },
		func(c *attachedCard) { c.stopId = queued },
		func(c *attachedCard) { c.receipt = queued },
		func(c *attachedCard) { c.opening.SignerSidecarId = env.world.laptop },
		func(c *attachedCard) { c.opening.Message.Thread[0] ^= 1 },
	} {
		changed := *current
		first := *current.opening
		message := *first.Message
		first.Message = &message
		changed.opening = &first
		change(&changed)
		if changed.withdrawnBy(opening) {
			t.Fatal("wrong proof counted")
		}
	}
}
