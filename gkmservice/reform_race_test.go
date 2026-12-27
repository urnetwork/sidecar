//go:build sidecar_testhooks

package gkmservice

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// FS-6's gkm leg (owner decision 82; §10.6's checks row, §11.12): a claim held at its gen PUT, its repo/ reread
// already passed, and a staged delivery of its rotation held at its own PUT, across a --now shred. Each write in
// flight lands after the shred's first pass, which is what the pass ten minutes later is for: after it nothing of the
// group stands, no generation, delivery, form or owner marker, and no route of the shredded repo writes anything again.
func TestGkmClaimAndWrapHeldAcrossAShredRecreateNothing(t *testing.T) {
	world := newGkmActiveWorld(t)
	fixture := world.fixture
	groupId := world.groupId
	reader := world.newReader("sc-reader")
	key2, claim2 := world.nextGeneration(world.admin, world.key1, nil)
	wrapOf := func(key *sidecar.EvsRepoKey) []byte {
		return world.readerWrap(world.admin, key, reader.sidecarId, reader.xwingPublicKey, sidecar.GkmDeliveryStaged, nil, fixture.clock.Now())
	}
	delivery := wrapOf(key2)
	shred := func(final bool) {
		t.Helper()
		if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, final, fixture.settings); err != nil {
			t.Errorf("the shred: %v", err)
		}
	}
	claimHeld, wrapHeld, wrapCode := 0, 0, 0
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if key != gkmBarrierNumberKey(groupId, 2) {
			return
		}
		switch name {
		case BarrierGenClaimBefore:
			claimHeld += 1
			if claimHeld != 1 {
				return
			}
			// the claim holds here; a delivery of its rotation arrives and is held at its own write, and with both in
			// flight evs marks the repo and runs the shred's first pass
			wrapCode = world.postWrap(world.adminToken, 2, gkmTestC8(key2), delivery)
		case BarrierWrapPutBefore:
			// on the one goroutine the delivery's batch writes from, which the claim's waits for
			wrapHeld += 1
			if wrapHeld != 1 {
				return
			}
			fixture.setRepoState(world.repoId, "meta-2", protocol.EvsRepoState_EVS_REPO_SHREDDING)
			shred(false)
			if keys := fixture.groupKeys(groupId); !slices.Equal(keys, []string{"meta-2/" + GkmGroupOwnerKey(groupId)}) {
				t.Errorf("the shred's first pass left %v", keys)
			}
		}
	}})
	defer sidecar.SetTestHooks(nil)

	recorder := world.postClaim(world.adminToken, 2, claim2)
	if claimHeld != 1 || wrapHeld != 1 {
		t.Fatalf("the claim was held %d times and the delivery %d", claimHeld, wrapHeld)
	}
	// both writes were in flight at the first pass and landed after it
	if recorder.Code != http.StatusCreated || wrapCode != http.StatusCreated {
		t.Fatalf("the writes in flight answered %d and %d", recorder.Code, wrapCode)
	}
	if keys := fixture.groupKeys(groupId); len(keys) != 3 || fixture.object("meta-2", GkmGenerationKey(groupId, 2)) == nil {
		t.Fatalf("the writes in flight did not land after the first pass, the schedule held nothing: %v", keys)
	}
	// nothing new starts on the shredding repo
	key3, claim3 := world.nextGeneration(world.admin, key2, nil)
	if code := world.postClaim(world.adminToken, 3, claim3).Code; code != http.StatusForbidden {
		t.Errorf("a claim in a shredding repo: %d", code)
	}
	if code := world.postWrap(world.adminToken, 3, gkmTestC8(key3), wrapOf(key3)); code != http.StatusForbidden {
		t.Errorf("a delivery in a shredding repo: %d", code)
	}
	if recorder := world.postCreate(world.createRequest(testId("group-again"))); recorder.Code != http.StatusForbidden {
		t.Errorf("a creation in a shredding repo: %d", recorder.Code)
	}

	// §11.12's step 6, ten minutes later: the stragglers go, and the forms last
	fixture.clock.Advance(10 * time.Minute)
	shred(true)
	if keys := fixture.groupKeys(groupId); len(keys) != 0 || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil {
		t.Errorf("the shred left the group's form or %v", keys)
	}
	// and the repo, shredded, takes nothing: a re-seed's form alone would, in re-seed mode, of a repo marked deleted
	fixture.setRepoState(world.repoId, "meta-2", protocol.EvsRepoState_EVS_REPO_SHREDDED)
	if recorder := world.postReform(testId("group-reseeded"), groupId, 1); recorder.Code != http.StatusForbidden {
		t.Errorf("a GroupForm for a shredded repo: %d", recorder.Code)
	}
}
