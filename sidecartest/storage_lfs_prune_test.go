//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daily git-lfs prune on a device of the store a repo leaves, at every step of the repo's move, run whole there or
// with its reads done before the move began and its removal held until then, and the store's purge right after it. Until
// the cut the removal is a write like any other and moves with the repo; from the cut on the store takes none, so
// nothing is removed. The move ends done each time, the object the branch needs whole in the new store, and the next
// prune there takes the one nothing needs.
func TestStorageMigrateBesideAGitLfsPrune(t *testing.T) {
	for _, point := range []struct {
		name string
		// the engine's barrier, or the request it is
		barrier sidecar.StorageMigrateBarrier
		cut     bool
	}{
		{name: "before the copy", barrier: sidecar.StorageMigrateBarrierCopy},
		{name: "during the copy"},
		{name: "right before the cut"},
		{name: "after the cut", barrier: sidecar.StorageMigrateBarrierFinal, cut: true},
		{name: "before the check", barrier: sidecar.StorageMigrateBarrierVerify, cut: true},
		{name: "before the new store opens", barrier: sidecar.StorageMigrateBarrierActivate, cut: true},
		{name: "before the old store lets go", barrier: sidecar.StorageMigrateBarrierFree, cut: true},
	} {
		for _, held := range []bool{false, true} {
			what := fmt.Sprintf("%s, held %t", point.name, held)
			store := newVersionlessWorld(t)
			mirrorWorldAdmin(store, "w")
			writer := store.format2Device("w")
			needed, unneeded := versionlessContent("an object the branch needs", 40*1024), versionlessContent("an object nothing needs", 40*1024)
			for _, content := range [][]byte{needed, unneeded} {
				if _, err := sidecar.NewEvsLfsStore(writer.repo).Put(store.ctx, sha256.Sum256(content), int64(len(content)), bytes.NewReader(content)); err != nil {
					t.Fatal(err)
				}
			}
			repository := NewLfsPruneRepository(t, needed, store.clock)
			store.clock.Advance(31 * 24 * time.Hour)
			// a month on, a device's next write turns the repo's key, which this world's groups step brings over only
			// where it turned before the move
			if _, err := writer.write("notes", []byte("a month later")); err != nil {
				t.Fatal(err)
			}
			world := newMigrateWorldOf(t, store, writer)
			world.admitFormat2(world.destination.host, "  reseed: true\n")
			purger := world.startPurger()

			var result *sidecar.EvsLfsPruneResult
			var pruneErr error
			run := func() { result, pruneErr = repository.Prune(world.ctx, writer.repo, nil) }
			if held {
				read, remove, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					asked := 0
					result, pruneErr = repository.Prune(world.ctx, writer.repo, func(context.Context) error {
						if asked += 1; asked == 2 {
							close(read)
							<-remove
						}
						return nil
					})
				}()
				select {
				case <-read:
				case <-done:
					t.Fatalf("%s: the prune ended before its removal: %+v, %v", what, result, pruneErr)
				}
				run = func() {
					close(remove)
					<-done
				}
			}
			ran := false
			reach := func() {
				if ran {
					return
				}
				ran = true
				run()
				world.purgeDue(purger)
				if !point.cut {
					// what the purge took is no longer the source's to keep
					world.held = world.sourceSegments()
				}
			}
			switch point.name {
			case "during the copy":
				world.destination.before = func(request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/migrate") {
						reach()
					}
				}
			case "right before the cut":
				world.source.before = func(request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/move") {
						reach()
					}
				}
			}
			engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, _ sidecar.Id, _ sidecar.Id) error {
				if point.barrier != "" && barrier == point.barrier {
					reach()
				}
				return nil
			})
			world.propose(engine)
			migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
			if err != nil || !ran {
				t.Fatalf("%s: the move, the prune ran %t: %v", what, ran, err)
			}
			world.checkMoved(migration, nil)
			removed := []sidecar.EvsLfsOid{sha256.Sum256(unneeded)}
			if point.cut {
				if pruneErr == nil || len(result.Removed) != 0 {
					t.Fatalf("%s: a prune of a store that was cut: %+v, %v", what, result, pruneErr)
				}
			} else if pruneErr != nil || !slices.Equal(result.Removed, removed) {
				t.Fatalf("%s: the prune: %+v, %v", what, result, pruneErr)
			}

			world.useStore(world.destination)
			keeper := world.format2Device("w")
			moved := sidecar.NewEvsLfsStore(keeper.repo)
			whole := func(content []byte) bool {
				out := &bytes.Buffer{}
				_, err := moved.Get(world.ctx, sha256.Sum256(content), out)
				return err == nil && bytes.Equal(out.Bytes(), content)
			}
			if !whole(needed) || whole(unneeded) != point.cut {
				t.Fatalf("%s: in the new store the needed object is whole %t, the other %t", what, whole(needed), whole(unneeded))
			}
			if !point.cut {
				removed = nil
			}
			if result, err := repository.Prune(world.ctx, keeper.repo, nil); err != nil || !slices.Equal(result.Removed, removed) || !whole(needed) {
				t.Fatalf("%s: the new store's prune: %+v, %v", what, result, err)
			}
			world.useStore(world.source)
		}
	}
}
