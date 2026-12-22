//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"testing"
)

// Counts how often one file's history is read in a repo.
type testCountedHistoryRepo struct {
	AgentsRepoAccess
	path  string
	count *int
}

// See AgentsRepoAccess.
func (self *testCountedHistoryRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.Path == self.path {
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

// Each run's thread holds a word from its session's agent, whose card confirms the sender. A list of three runs reads that
// card as often as a list of one: it was read again for every run, by the app every two seconds and by the session's
// device every second.
func TestAttachedCardsJudgedByOneRead(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	ctx := t.Context()
	person, host := testAttachedVault(t, env.phone), testAttachedVault(t, env.laptop)
	send := func() {
		t.Helper()
		sent, err := person.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request",
			Offer: agentCardIdText(env.world.laptop) + "/session", Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"})
		if err != nil {
			t.Fatal(err)
		}
		thread, err := env.laptop.Thread(ctx, sent.RepoId, sent.Message.Thread)
		if err != nil {
			t.Fatal(err)
		}
		card, err := host.card(ctx, thread, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.reply(ctx, card, &AgentAttachedRun{Op: "queued", Device: "laptop", Label: "project", Place: 1}, AgentMessageId{}); err != nil {
			t.Fatal(err)
		}
	}
	// what one list of the runs reads of the agent's card at client, and how many acknowledged runs it shows
	list := func(client *AgentsClient) (int, int) {
		t.Helper()
		count := 0
		unwrapped := client.args.Repo
		defer func() { client.args.Repo = unwrapped }()
		client.args.Repo = func(repoId Id) AgentsRepoAccess {
			repo := unwrapped(repoId)
			if repo == nil {
				return nil
			}
			return &testCountedHistoryRepo{AgentsRepoAccess: repo, path: AgentCardPath(env.fix.Name), count: &count}
		}
		cards, err := testAttachedVault(t, client).cards(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		shown := 0
		for _, card := range cards {
			if card.Acknowledged {
				shown++
			}
		}
		return count, shown
	}
	send()
	single, shown := list(env.phone)
	if single == 0 || shown != 1 {
		t.Fatalf("one run's list reads its agent's card %d times and shows %d runs", single, shown)
	}
	send()
	send()
	if several, shown := list(env.phone); several != single || shown != 3 {
		t.Fatalf("three runs' list reads their agent's card %d times, one run's %d, and shows %d runs", several, single, shown)
	}
}
