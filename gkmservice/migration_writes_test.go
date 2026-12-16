package gkmservice

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestGkmMigrateFreezesWritesAndLetsReadsThrough(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	writes := newGkmMigrationWrites()
	fixture.engine.deps.migrationWrites = writes
	form := world.sourceForm()
	key := GkmFormKey(world.repoId, 1)
	if got := world.migrate(key, form); got != http.StatusOK {
		t.Fatalf("the original writer got %d", got)
	}
	if !writes.enter() {
		t.Fatal("the writer was not admitted before the freeze")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type frozen struct {
		release func()
		err     error
	}
	ready := make(chan frozen, 1)
	go func() {
		release, err := writes.freeze(ctx, fixture.ctx, fixture.engine.repos.forgetAll)
		ready <- frozen{release, err}
	}()
	for {
		state, next := writes.state.Get()
		if state.holds != 0 {
			break
		}
		select {
		case <-next:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	select {
	case <-ready:
		t.Fatal("the freeze returned with a writer in flight")
	default:
	}
	if got := world.migrate(key, form); got != http.StatusServiceUnavailable {
		t.Fatalf("the next writer got %d", got)
	}
	path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/forms"
	if got := fixture.serve(http.MethodGet, path, world.token, nil).Code; got != http.StatusOK {
		t.Fatalf("a reader got %d", got)
	}
	writes.leave()
	result := <-ready
	if result.err != nil {
		t.Fatal(result.err)
	}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_MOVING, testId("moving away"))
	result.release()
	result.release()
	if got := world.migrate(key, form); got != http.StatusForbidden {
		t.Fatalf("the writer got %d after release", got)
	}
}
