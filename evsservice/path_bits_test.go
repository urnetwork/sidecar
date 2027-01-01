package evsservice

import (
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A window of count entries, each of a push that changed one file of its own in the directory other.
func pathBitsTestWindow(count int) []*sidecar.EvsWindowEntry {
	window := make([]*sidecar.EvsWindowEntry, count)
	for i := range window {
		changed := []sidecar.EvsTokenPath{worldPath("other", fmt.Sprintf("file-%d", i))}
		window[i] = &sidecar.EvsWindowEntry{PushId: sidecar.NewId(), PathsDigest: sidecar.NewEvsPathsDigest(changed, nil)}
	}
	return window
}

// Bits made once answer as MayChange does for each path, at digests of few paths and of many.
func TestPathBitsAnswerAsMayChange(t *testing.T) {
	paths := []sidecar.EvsTokenPath{{}, worldPath("a"), worldPath("a", "b"), worldPath("a", "b", "c", "d", "e")}
	for i := 0; i < 200; i += 1 {
		paths = append(paths, worldPath("other", fmt.Sprintf("file-%d", i)), worldPath(fmt.Sprintf("top-%d", i)))
	}
	matches := map[bool]int{}
	for _, changedCount := range []int{0, 1, 4, 16} {
		for round := 0; round < 20; round += 1 {
			changed := []sidecar.EvsTokenPath{}
			for i := 0; i < changedCount; i += 1 {
				changed = append(changed, paths[(round*31+i*17)%len(paths)])
			}
			digest := sidecar.NewEvsPathsDigest(changed, nil)
			for _, path := range paths {
				want := digest.MayChange(path)
				if digest.MayChangeBits(sidecar.NewEvsPathBits(path)) != want {
					t.Fatalf("a push of %d paths: the bits of %s answer %v", changedCount, path.KeyString(), !want)
				}
				matches[want] += 1
			}
		}
	}
	if matches[true] == 0 || matches[false] == 0 {
		t.Fatalf("the digests told nothing apart: %v", matches)
	}
}

// A path is hashed once for the whole window: what a push of thousands of paths costs at step 4 grows by the window's
// entries in comparisons of digests, not in hashes of every path and prefix, which kept such a push past step 7's window
// at each run, so it never committed. A hash allocates its path's bytes, so the allocations count them.
func TestAPathIsHashedOnceForAWholeWindow(t *testing.T) {
	world := newEvsWorld(t)
	path := worldPath("held", "directory", "file")
	records := NewRecordCache(world.settings)
	scanAllocs := func(count int) float64 {
		window := []*sidecar.EvsWindowEntry{}
		for _, entry := range pathBitsTestWindow(count) {
			if !entry.PathsDigest.MayChange(path) {
				window = append(window, entry)
			}
		}
		if len(window) < count/2 {
			t.Fatalf("%d of %d entries rule the path out", len(window), count)
		}
		read := &EvsEntryRead{TokenPath: path}
		return testing.AllocsPerRun(20, func() {
			scan := &newestScan{ctx: world.ctx, read: read, window: window, firstVersion: 1}
			newest, err := scan.below(uint64(len(window)) + 1)
			if err != nil || newest.Exists {
				t.Fatalf("%+v %v", newest, err)
			}
		})
	}
	if few, many := scanAllocs(8), scanAllocs(512); few < many {
		t.Errorf("the newest rule allocates %.0f times over 8 entries and %.0f over 512", few, many)
	}

	windowPaths := []*windowPath{}
	for i := 0; i < 100; i += 1 {
		windowPaths = append(windowPaths, newWindowPath(worldPath("held", fmt.Sprintf("file-%d", i))))
	}
	entry := &sidecar.EvsWindowEntry{}
	touchAllocs := func(paths []*windowPath) float64 {
		return testing.AllocsPerRun(20, func() {
			if records.mayTouchAny("cluster", entry, world.repoId, world.refId, paths) {
				t.Fatal("a push of no path touches one")
			}
		})
	}
	if one, all := touchAllocs(windowPaths[:1]), touchAllocs(windowPaths); one < all {
		t.Errorf("one entry costs %.0f allocations for one path and %.0f for 100", one, all)
	}
}
