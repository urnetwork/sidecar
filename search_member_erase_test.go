//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Which ERASEs a member's search cache is told of (search_member_erase.go), over the real engine: each that counts in
// full, once. One that nothing shows was an admin's takes no file, doesn't keep the others from taking theirs, and
// holds the cache's record of them back, so it is judged again at a later look.
func TestTheSearchCacheIsToldOfEachEraseThatCountsOnce(t *testing.T) {
	world := newTestErasureJudgedWorld(t)
	laptop := world.newClient(world.ownerId, sidecartest.NewFakeStore().Root())
	// the key each hint names, by its version, and how far they reach
	hints := func(name string, client *sidecar.EvsClient, done sidecar.SearchErasuresForTest, past map[uint64]bool, want map[uint64]uint16) sidecar.SearchErasuresForTest {
		t.Helper()
		erases, reached, err := sidecar.SearchErasesAfterForTest(t.Context(), client, world.repoId, done, past)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if versions := slices.Sorted(maps.Keys(erases)); !slices.Equal(versions, slices.Sorted(maps.Keys(want))) {
			t.Fatalf("%s: hints of versions %v, want %v", name, versions, want)
		}
		for version, keyIndex := range want {
			erase := erases[version]
			if erase.RepoId != world.repoId || erase.ErasureId == (sidecar.Id{}) || len(erase.Keys) != 1 ||
				erase.Keys[0].SlotId != world.slotId || erase.Keys[0].KeyIndex != keyIndex {
				t.Fatalf("%s: the hint of version %d is %+v", name, version, erase)
			}
		}
		return reached
	}
	none := sidecar.SearchErasuresForTest{}
	if reached := hints("no ERASE yet", laptop, none, nil, nil); reached != none {
		t.Fatalf("a repo with no ERASE reaches %d", reached.Version)
	}
	world.erase(world.phoneId, 0)
	world.erase(world.phoneId, 1)
	reached := hints("the laptop", laptop, none, nil, map[uint64]uint16{1: 0, 2: 1})
	if reached.Version != 2 {
		t.Fatalf("the laptop's reach %d", reached.Version)
	}
	if again := hints("the laptop again", laptop, reached, nil, nil); again != reached {
		t.Fatalf("a second look reaches %d", again.Version)
	}
	world.erase(world.ownerId, 2)
	world.remove(world.phoneId)
	world.authLog.Retain(world.Pin().GetVersion())
	if reached = hints("the laptop past the base", laptop, reached, nil, map[uint64]uint16{3: 2}); reached.Version != 3 {
		t.Fatalf("the laptop's reach %d after the third", reached.Version)
	}
	// a record of another history starts from the first again, whatever was applied past it there
	other := reached
	other.Chain[0] ^= 1
	if again := hints("another history", laptop, other, map[uint64]bool{2: true}, map[uint64]uint16{1: 0, 2: 1, 3: 2}); again != reached {
		t.Fatalf("another history reaches %d", again.Version)
	}
	// a device set up anew can't tell whether the removed phone's two were an admin's: only the owner's takes files
	fresh := world.newClient(world.ownerId, sidecartest.NewFakeStore().Root())
	held := hints("a device set up anew", fresh, none, nil, map[uint64]uint16{3: 2})
	if held != none {
		t.Fatalf("what isn't judged is recorded through %d", held.Version)
	}
	if again := hints("that device again", fresh, held, map[uint64]bool{3: true}, nil); again != none {
		t.Fatalf("that device's second look reaches %d", again.Version)
	}
}
