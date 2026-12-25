//go:build !ios_extension && !sidecar_http

package sidecar

// A status that its writer replaces between a reader's listing and its read.

import (
	"context"
	"fmt"
	"io"
	"testing"
)

// A reach of an agents repo whose writer replaces the listed version before each of the first replaces reads of one.
type testAgentsReplacedRepo struct {
	AgentsRepoAccess
	replaces int
	replace  func()
	listings int
}

// Counts the listing.
func (self *testAgentsReplacedRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	self.listings += 1
	return self.AgentsRepoAccess.History(ctx, args)
}

// Replaces the listed version before each of the first reads, which then finds it collected.
func (self *testAgentsReplacedRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if 0 < self.replaces {
		self.replaces -= 1
		self.replace()
		return nil, fmt.Errorf("%w: version %d was replaced", ErrEvsCollected, args.Version)
	}
	return self.AgentsRepoAccess.ReadHead(ctx, args, out)
}

// A status is versionless, so one its writer replaces between a reader's listing and its content is gone. The reader
// takes the one that replaced it: read as none, it would refuse a child on another device its parent (childAncestry).
func TestStatusReplacedWhileReadIsReadAgain(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	write := func(activity string) {
		t.Helper()
		if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "fix", Status: env.working(activity)}); err != nil {
			t.Fatal(err)
		}
	}
	place, err := env.phone.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	card, err := env.phone.readCard(world.ctx, place, "fix")
	if err != nil {
		t.Fatal(err)
	}
	read := func(repo *testAgentsReplacedRepo) *AgentStatusRead {
		t.Helper()
		status, err := agentsReadStatus(world.ctx, repo, place.authority, place.memberId, card.Card, world.settings, world.timers.Now(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	write("the first tests")

	count := 0
	replaced := &testAgentsReplacedRepo{AgentsRepoAccess: place.agentsRepo, replaces: 2, replace: func() {
		count += 1
		write(fmt.Sprintf("tests %d", count))
	}}
	if status := read(replaced); status.Status == nil || status.Status.Activity != "tests 2" || replaced.listings != 3 {
		t.Fatalf("a status replaced twice while it was read: %+v after %d listings", status, replaced.listings)
	}
	// a writer that never rests costs a bounded number of listings
	busy := &testAgentsReplacedRepo{AgentsRepoAccess: place.agentsRepo, replaces: 100, replace: replaced.replace}
	if status := read(busy); status.Status != nil || busy.listings != 1+world.settings.StatusReadRestartCount {
		t.Fatalf("a status replaced at each read: %+v after %d listings", status, busy.listings)
	}
	// a kept version whose content is gone was replaced by nothing
	gone := &testAgentsReplacedRepo{AgentsRepoAccess: place.agentsRepo, replaces: 100, replace: func() {}}
	if status := read(gone); status.Status != nil || gone.listings != 2 {
		t.Fatalf("a status whose content is gone: %+v after %d listings", status, gone.listings)
	}
}
