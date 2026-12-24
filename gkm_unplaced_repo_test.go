//go:build !sidecar_http

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gkm that answers 404 for a repo's forms, as production's does for some seconds after a reader asked ahead of the
// creator's PUT, until the test has it read the repo's place.
type gkmUnplacedApi struct {
	*gkmFakeApi
	placed atomic.Bool
}

func (self *gkmUnplacedApi) LatestGroupForm(ctx context.Context, repoId sidecar.Id) (*bridge.Signed, error) {
	if !self.placed.Load() {
		return nil, &sidecar.GkmError{Status: http.StatusNotFound}
	}
	return self.LatestMigrationForm(ctx, repoId)
}

// Waits for the follow-up that comes next at the given time.
func awaitGkmUnplacedRetry(t *testing.T, world *gkmFlowWorld, at time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		pending, added := world.clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-ctx.Done():
			t.Fatalf("no follow-up stands at %s: %v", at, pending)
		}
	}
}

// A device that hears of a repo ahead of its creator's PUT is told that the key is on its way, not that gkm refused it,
// and takes the key by itself once gkm finds the repo: no hint comes again.
func TestARepoGkmHasNotPlacedYetIsAskedForAgain(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	agent := world.admitAgent("agent", false)
	// the delivery to the agent, which waits at gkm behind its 404
	world.stateFor()
	world.advance(time.Minute)
	if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	unplaced := &gkmUnplacedApi{gkmFakeApi: agent.api}
	agent.groupApi = unplaced
	agent.restart()
	ctx, cancel := context.WithCancel(world.ctx)
	defer cancel()
	hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	agent.client.AttachHints(ctx, hints)

	held, taken := agent.client.RepoKeyHeld(world.repoId)
	if held {
		t.Fatal("the agent holds a key it never took")
	}
	_, err = agent.client.CurrentRepoKey(world.ctx, world.repoId)
	if !errors.Is(err, sidecar.ErrGkmUnavailable) || !errors.Is(err, sidecar.ErrGkmKeyMissing) || !sidecar.IsGkmStatus(err, http.StatusNotFound) {
		t.Fatalf("the key of a repo gkm has not placed: %v", err)
	}

	// still unplaced at the first follow-up, so the next comes twice as long after it
	retry := sidecar.DefaultGkmSettings().UnplacedRetryInterval
	awaitGkmUnplacedRetry(t, world, world.clock.Now().Add(retry))
	world.advance(retry)
	awaitGkmUnplacedRetry(t, world, world.clock.Now().Add(2*retry))
	unplaced.placed.Store(true)
	world.advance(2 * retry)
	select {
	case <-taken:
	case <-time.After(10 * time.Second):
		t.Fatal("no follow-up took the key once gkm found the repo")
	}
	if key, err := agent.client.CurrentRepoKey(world.ctx, world.repoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the key once gkm found the repo: %v", err)
	}
	if len(agent.alarms) != 0 {
		t.Errorf("the agent alarmed: %+v", agent.alarms[0])
	}
}
