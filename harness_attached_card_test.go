//go:build !ios_extension && !sidecar_http

package sidecar

// What a run's card tells, and how often a list of attached runs reads the member's cards (harness_attached_card.go).

import (
	"context"
	"testing"
)

// Counts how often one file's history is walked in a repo, however many answers a walk takes.
type testCountedHistoryRepo struct {
	AgentsRepoAccess
	path  string
	count *int
}

// See AgentsRepoAccess.
func (self *testCountedHistoryRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.Path == self.path && args.After == nil {
		*self.count++
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// A list of runs reads the member's cards as often for three runs as for one. An agent no run names stands for all
// the member's others: finding where the person reads answers once read its card again for every run.
func TestAttachedCardsReadMemberOnce(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	count := 0
	unwrapped := env.phone.args.Repo
	env.phone.args.Repo = func(repoId Id) AgentsRepoAccess {
		repo := unwrapped(repoId)
		if repo == nil {
			return nil
		}
		return &testCountedHistoryRepo{AgentsRepoAccess: repo, path: AgentCardPath(env.boss.Name), count: &count}
	}
	// what one list reads, and how many runs it shows
	list := func() (int, int) {
		t.Helper()
		count = 0
		cards, err := testAttachedVault(t, env.phone).cards(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return count, len(cards)
	}
	send := func() {
		t.Helper()
		if _, err := testAttachedVault(t, env.phone).postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request",
			Offer: agentCardIdText(env.world.laptop) + "/session", Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}); err != nil {
			t.Fatal(err)
		}
	}
	send()
	single, shown := list()
	if single == 0 || shown != 1 {
		t.Fatalf("one run's list reads another agent's card %d times and shows %d runs", single, shown)
	}
	send()
	send()
	if several, shown := list(); several != single || shown != 3 {
		t.Fatalf("three runs' list reads another agent's card %d times, one run's %d, and shows %d runs", several, single, shown)
	}
}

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
	if card.SwitchTo != "" {
		t.Error("a run offers another session of a harness that can't start one", card.SwitchTo)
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
