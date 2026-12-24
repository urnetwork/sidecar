// A key that turns while a merge copies its repo, on the real evs engine (DESIGN.md 10.5's merge row, 11.13.1's copy
// row): a repo's key turns by itself, at the first write past its schedule, and the source takes writes until its cut. At
// each point between the destination's first form and the cut the move carries the later generation and ends, and a move
// that failed on one ends when it is run again.

package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageMigrateFollowsAKeyThatTurnsWhileItCopies(t *testing.T) {
	for _, point := range []struct {
		name string
		// the engine's barrier, or the request it is
		barrier sidecar.StorageMigrateBarrier
	}{
		{name: "after the form", barrier: sidecar.StorageMigrateBarrierKeysForm},
		{name: "after the copy", barrier: sidecar.StorageMigrateBarrierCopy},
		{name: "during the copy"},
		{name: "right before the cut"},
	} {
		for _, blind := range []bool{false, true} {
			what := fmt.Sprintf("%s, a mover that forms once %t", point.name, blind)
			world := newMigrateWorld(t)
			world.keys = &migrateWorldKeys{
				world: world, blind: blind, sourceGenesis: sha256.Sum256([]byte("source Genesis")),
				holder: sidecar.GkmHolder{Kind: sidecar.GkmHolderLeaf, Id: world.writer.signer.SidecarId.Bytes()},
			}
			_, formed, ok := world.gkm.Newest(world.repoId)
			if !ok {
				t.Fatal("the source holds no group of the repo")
			}
			paths, late := migrateWorldPaths(), bytes.Repeat([]byte("written a month later; "), 100)
			paths["ledger/late"] = late
			turned := false
			var writeErr error
			turn := func() {
				if turned {
					return
				}
				turned = true
				world.clock.Advance(31 * 24 * time.Hour)
				_, writeErr = world.writer.write("ledger/late", late)
			}
			switch point.name {
			case "during the copy":
				world.destination.before = func(request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/migrate") {
						turn()
					}
				}
			case "right before the cut":
				world.source.before = func(request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/move/migration") {
						turn()
					}
				}
			}
			engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, migrationId sidecar.Id, repoId sidecar.Id) error {
				if point.barrier != "" && barrier == point.barrier {
					turn()
				}
				return nil
			})
			world.proposeMerge(engine)
			migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
			if _, newest, _ := world.gkm.Newest(world.repoId); !turned || writeErr != nil || newest != formed+1 {
				t.Fatalf("%s: the source's key stands at gen/%d, formed at gen/%d, the write that turns it: %t, %v", what, newest, formed, turned, writeErr)
			}
			if blind {
				// what a mover that forms once meets: the destination takes no push of the generation it lacks
				if err == nil {
					t.Fatalf("%s: the move did not stop at the generation its last write is sealed to: %+v", what, migration)
				}
				if state := world.repoState(world.source); state == protocol.EvsRepoState_EVS_REPO_MOVED {
					t.Fatalf("%s: the source let go of a repo that did not arrive", what)
				}
				world.keys.blind = false
				// the destination keeps the forms it read for this long
				world.clock.Advance(evsservice.DefaultEvsSettings().GroupFormCacheTtl)
				migration, err = engine.Resume(world.ctx, world.migrationId, sidecar.SidecarActConfirmed)
			}
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if world.keys.forms != 2 {
				t.Fatalf("%s: the destination's group was formed %d times, not once more for the turn", what, world.keys.forms)
			}
			world.checkMoved(migration, paths)
		}
	}
}
