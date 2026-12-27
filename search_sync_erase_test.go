//go:build !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// The hint of one path's slot key, as an ERASE of the world's repo names it.
func (self *testSyncWorld) eraseHint(path string) *SearchErase {
	return &SearchErase{RepoId: self.repoId, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{{SlotId: self.source.slotOf(path).slotId, KeyIndex: 0}}}
}

// The paths of a snapshot's files, sorted.
func testSnapshotPaths(snapshot *SearchSyncSnapshot) []string {
	paths := []string{}
	for _, file := range snapshot.Files() {
		paths = append(paths, file.Path)
	}
	slices.Sort(paths)
	return paths
}

// An ERASE's hint takes the index file under the key it destroys out of the cache and ends the repo's open searches, and
// a search after it goes over the files that are left: on the code before, the manifest went on naming the file, and a
// search over it failed. How far the ERASEs were applied is kept with the files, through a restart, and the next round
// fetches what the ref still lists.
func TestAnEraseTakesItsIndexFileAndASearchGoesOnOverTheRest(t *testing.T) {
	world := newTestSyncWorld(t, false)
	world.source.slotKeyed = true
	world.push(t, evsTestId("writer"), "first", 2)
	world.push(t, evsTestId("second writer"), "second", 2)
	world.round(t)
	cache := world.cache.cache
	open := world.snapshot(t)
	before := testSnapshotPaths(open)
	if len(before) < 2 {
		t.Fatalf("the round kept %v", before)
	}
	if applied, holds, err := cache.erasuresApplied(world.repoId); err != nil || !holds || applied.Version != 0 {
		t.Fatalf("before an ERASE, applied through %d, something to name %t: %v", applied.Version, holds, err)
	}
	erasedPath := before[0]
	reached := evsCacheErased{Version: 7, Chain: [32]byte{7}}
	if err := world.sync.applyErases(t.Context(), world.repoId, []*SearchErase{world.eraseHint(erasedPath)}, reached); err != nil {
		t.Fatal(err)
	}
	select {
	case <-open.Ended():
	default:
		t.Error("a search opened before the ERASE goes on")
	}
	check := func(label string) {
		t.Helper()
		held, err := cache.Ref(world.repoId, world.refId)
		if err != nil || held == nil {
			t.Fatalf("%s: held %+v, %v", label, held, err)
		}
		if slices.ContainsFunc(held.Files, func(file SearchCacheFile) bool { return file.Key.Path == erasedPath }) {
			t.Fatalf("%s: the file under the destroyed key is still kept", label)
		}
		snapshot := world.snapshot(t)
		if paths := testSnapshotPaths(snapshot); !slices.Equal(paths, before[1:]) {
			t.Fatalf("%s: a search goes over %v, want %v", label, paths, before[1:])
		}
		world.assertReopens(t, snapshot)
		if applied, holds, err := cache.erasuresApplied(world.repoId); err != nil || !holds || applied != reached {
			t.Fatalf("%s: applied through %d, something to name %t: %v", label, applied.Version, holds, err)
		}
	}
	check("after the ERASE")
	world.restart(t)
	check("after a restart")

	fetched := len(world.source.fetched())
	world.round(t)
	if again := world.source.fetched()[fetched:]; len(again) != 1 {
		t.Fatalf("the next round fetched %v, want the one file that went", again)
	}
	if paths := testSnapshotPaths(world.snapshot(t)); !slices.Equal(paths, before) {
		t.Fatalf("after the next round a search goes over %v, want %v", paths, before)
	}
}

// Another repo's cache, and a hint that isn't one, change nothing.
func TestAnEraseLeavesOtherFilesAndRecordsNothingWhereItFails(t *testing.T) {
	world := newTestSyncWorld(t, false)
	world.source.slotKeyed = true
	world.push(t, evsTestId("writer"), "first", 2)
	world.round(t)
	before := testSnapshotPaths(world.snapshot(t))
	reached := evsCacheErased{Version: 3, Chain: [32]byte{3}}
	malformed := &SearchErase{RepoId: world.repoId, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{{}}}
	if err := world.sync.applyErases(t.Context(), world.repoId, []*SearchErase{malformed}, reached); !errors.Is(err, ErrSearchCacheArgs) {
		t.Fatalf("a hint of no slot: %v", err)
	}
	if applied, _, err := world.cache.cache.erasuresApplied(world.repoId); err != nil || applied.Version != 0 {
		t.Fatalf("a failed hint was recorded through %d: %v", applied.Version, err)
	}
	other := NewId()
	hint := world.eraseHint(before[0])
	hint.RepoId = other
	if err := world.sync.applyErases(t.Context(), other, []*SearchErase{hint}, reached); err != nil {
		t.Fatal(err)
	}
	if paths := testSnapshotPaths(world.snapshot(t)); !slices.Equal(paths, before) {
		t.Fatalf("another repo's ERASE left %v of %v", paths, before)
	}
}
