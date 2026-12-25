//go:build !ios_extension && !sidecar_http

package sidecar

// How often a list of attached runs reads the member's cards (harness_attached_card.go).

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
