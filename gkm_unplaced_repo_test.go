//go:build !sidecar_http

package sidecar_test

// A repo's key asked for before gkm has placed the repo.

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gkm that answers refusal for a repo's forms, or for refusedRoute where that is set, until the test has it read the
// repo's place: 404, as production's does for some seconds after a reader asked ahead of the creator's PUT, or what a
// holder that is starting, gone or behind its own log answers.
type gkmUnplacedApi struct {
	*gkmFakeApi
	refusal      error
	refusedRoute string
	placed       atomic.Bool
}

// Whether route is one that answers refusal now.
func (self *gkmUnplacedApi) refuses(route string) bool {
	return !self.placed.Load() && (self.refusedRoute == route || self.refusedRoute == "" && route == "LatestGroupForm")
}

// Refused while the repo is not placed and this route refuses.
func (self *gkmUnplacedApi) Generations(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	if self.refuses("Generations") {
		return nil, self.refusal
	}
	return self.gkmFakeApi.Generations(ctx, repoId, groupId, since)
}

// Refused while the repo is not placed and this route refuses.
func (self *gkmUnplacedApi) Wraps(ctx context.Context, repoId sidecar.Id, groupId sidecar.Id, generation uint64, query *sidecar.GkmWrapsQuery) (*protocol.GkmWrapsReply, error) {
	if self.refuses("Wraps") {
		return nil, self.refusal
	}
	return self.gkmFakeApi.Wraps(ctx, repoId, groupId, generation, query)
}

// Refused while the repo is not placed and this route refuses; the store's newest form after that.
func (self *gkmUnplacedApi) LatestGroupForm(ctx context.Context, repoId sidecar.Id) (*bridge.Signed, error) {
	if self.refuses("LatestGroupForm") {
		return nil, self.refusal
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
	unplaced := &gkmUnplacedApi{gkmFakeApi: agent.api, refusal: &sidecar.GkmError{Status: http.StatusNotFound}}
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

// A device that joins a network's store asks its gkm for the config's key once, as its rows-only pass reaches the entry
// that admits it. A gkm that gave no answer then, its holder still loading the network's state or its connection just
// gone, or that refused the device because its gate has yet to take that entry, is asked again by itself, whichever of
// the ask's reads met it: no later page brings the state again, and no hint comes for an ask that failed.
func TestAConfigJoinGkmDidNotAnswerIsAskedForAgain(t *testing.T) {
	for _, failure := range []struct {
		route   string
		refusal error
	}{
		{"LatestGroupForm", &sidecar.GkmError{Status: http.StatusServiceUnavailable}},
		{"LatestGroupForm", sidecar.ErrStorageStoreUnreachable},
		{"LatestGroupForm", &sidecar.GkmError{Status: http.StatusForbidden}},
		{"Generations", &sidecar.GkmError{Status: http.StatusServiceUnavailable}},
		{"Generations", &sidecar.GkmError{Status: http.StatusForbidden}},
		{"Wraps", &sidecar.GkmError{Status: http.StatusServiceUnavailable}},
		{"Wraps", sidecar.ErrStorageStoreUnreachable},
	} {
		world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
		joining := world.admitAgent("joining", false)
		world.stateFor()
		world.advance(time.Minute)
		if _, err := world.flows[world.a].client.RotateRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
		unplaced := &gkmUnplacedApi{gkmFakeApi: joining.api, refusal: failure.refusal, refusedRoute: failure.route}
		joining.groupApi, joining.unconfirmed = unplaced, true
		joining.restart()
		ctx, cancel := context.WithCancel(world.ctx)
		defer cancel()
		hints, err := sidecar.NewGkmHints(ctx, &sidecar.GkmHintsArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		defer hints.Close()
		joining.client.AttachHints(ctx, hints)
		held, taken := joining.client.RepoKeyHeld(world.repoId)
		if held {
			t.Fatal("the joining device holds a key it never took")
		}

		joining.client.AuthUnconfirmed(world.stateFor(joining.gkmWorldDevice), world.repoId)
		retry := sidecar.DefaultGkmSettings().UnplacedRetryInterval
		awaitGkmUnplacedRetry(t, world, world.clock.Now().Add(retry))
		world.advance(retry)
		awaitGkmUnplacedRetry(t, world, world.clock.Now().Add(2*retry))
		unplaced.placed.Store(true)
		world.advance(2 * retry)
		select {
		case <-taken:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s, %v: no follow-up took the config's key once gkm answered", failure.route, failure.refusal)
		}
	}
}

// A device's own sync asks for a new repo's forms as its RepoCreate lands, ahead of the PUT that places it, and gkm goes
// on answering that 404 for some seconds. The creation right after the placement forms the group through it, for the
// repos any of their admins may finish as for others, where a Team's directory and record each waited for the device's
// next try. One of another device whose group stands and whose delivery has yet to come is still told so, and forms no
// second.
func TestCreateGroupFormedByAnyGoesPastTheNotFoundItsOwnSyncCached(t *testing.T) {
	world, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	args := world.createArgs()
	args.FormedByAny = true
	a, b := world.flows[world.a], world.flows[world.b]
	a.groupApi = &gkmUnplacedApi{gkmFakeApi: a.api, refusal: &sidecar.GkmError{Status: http.StatusNotFound}}
	a.restart()
	key, err := a.client.CreateGroup(world.ctx, args)
	if err != nil || key == nil || world.store.groupOwnerRepoIds[key.GroupId()] != world.repoId {
		t.Fatalf("a creation right after its repo's placement: %v, %v", key, err)
	}

	unplaced := &gkmUnplacedApi{gkmFakeApi: b.api, refusal: &sidecar.GkmError{Status: http.StatusNotFound}}
	b.groupApi = unplaced
	b.restart()
	if key, err := b.client.CreateGroup(world.ctx, args); key != nil || err == nil {
		t.Fatalf("another device's creation over the group that stands: %v, %v", key, err)
	}
	// nor does it form a second one where the 404 stays, whatever id it draws
	world.advance(2 * sidecar.DefaultGkmSettings().CreateGroupAbsentTimeout)
	if key, err := b.client.CreateGroup(world.ctx, args); key != nil || err == nil {
		t.Fatalf("another device's creation where gkm finds no group for long: %v, %v", key, err)
	}
	unplaced.placed.Store(true)
	// before its delivery came, then with it: the group's own key
	deliveries := map[string][]byte{}
	for _, path := range world.store.wrapPaths(key.GroupId(), 1) {
		deliveries[path] = world.store.pathWraps[path]
		delete(world.store.pathWraps, path)
	}
	if key, err := b.client.CreateGroup(world.ctx, args); key != nil || !errors.Is(err, sidecar.ErrGkmGroupFormed) {
		t.Fatalf("another device's creation once gkm finds the repo: %v, %v", key, err)
	}
	maps.Copy(world.store.pathWraps, deliveries)
	if taken, err := b.client.CreateGroup(world.ctx, args); err != nil || taken.GroupId() != key.GroupId() || !bytes.Equal(taken.Commitment(), key.Commitment()) {
		t.Fatalf("another device's creation once its delivery came: %v, %v", taken, err)
	}
	if forms := world.store.repoForms[world.repoId]; len(forms) != 1 {
		t.Errorf("%d forms", len(forms))
	}

	// any other refusal of the read still ends the creation, which the device's next run takes up
	refused, _ := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	args = refused.createArgs()
	args.FormedByAny = true
	a = refused.flows[refused.a]
	a.groupApi = &gkmUnplacedApi{gkmFakeApi: a.api, refusal: &sidecar.GkmError{Status: http.StatusForbidden}}
	a.restart()
	if key, err := a.client.CreateGroup(refused.ctx, args); key != nil || !sidecar.IsGkmStatus(err, http.StatusForbidden) {
		t.Fatalf("a creation whose read gkm refused: %v, %v", key, err)
	}
	if refused.store.callCount("CreateGroup") != 0 {
		t.Error("a creation whose read gkm refused was sent")
	}
}
