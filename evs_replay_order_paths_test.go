//go:build !ios_extension

package sidecar

import (
	"crypto/sha256"
	"math/rand/v2"
	"testing"
)

// How many of the entry versions are in memory.
func (self *evsReplayOrderPaths) heldCount() int {
	count := 0
	for _, page := range self.pages {
		count += len(page.entryVersions)
	}
	return count
}

// How many scratch files the orders over store have.
func evsReplayOrderPathFiles(t *testing.T, store SidecarStore) int {
	t.Helper()
	entries, err := scratchStoreOf(store).List("order-")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// No more entry versions are in memory than the setting says. The newest one of each path is found all the same, and
// the files that the others are in go with the walk.
func TestEvsReplayOrderPathsSpillPastTheirBound(t *testing.T) {
	store := newEvsTestStore(t)
	refIds := []Id{NewId(), NewId()}
	for _, maxCount := range []int{0, 1, 150, 1000} {
		paths, err := newEvsReplayOrderPaths(store, maxCount)
		if err != nil {
			t.Fatal(err)
		}
		random, want := rand.New(rand.NewPCG(uint64(maxCount), 1)), map[evsReseedOrderPath]uint64{}
		require := func(path evsReseedOrderPath) {
			t.Helper()
			if got, err := paths.entryVersion(path); err != nil || got != want[path] {
				t.Fatalf("at most %d in memory: version %d, want %d: %v", maxCount, got, want[path], err)
			}
		}
		for version := uint64(1); version <= 900; version += 1 {
			number := random.IntN(200)
			path := evsReseedOrderPath{refId: refIds[random.IntN(2)], pathSha256: sha256.Sum256([]byte{byte(number)})}
			require(path)
			if err := paths.keep(path, version); err != nil {
				t.Fatal(err)
			}
			want[path] = version
			if held := paths.heldCount(); max(1, maxCount) < held {
				t.Fatalf("%d are in memory, want at most %d", held, max(1, maxCount))
			}
		}
		for path := range want {
			require(path)
		}
		if fileCount := evsReplayOrderPathFiles(t, store); (0 < fileCount) != (maxCount < len(want)) {
			t.Errorf("at most %d of %d in memory: %d files", maxCount, len(want), fileCount)
		}
		paths.close()
		if fileCount := evsReplayOrderPathFiles(t, store); fileCount != 0 {
			t.Errorf("at most %d in memory: %d files stay", maxCount, fileCount)
		}
	}
}

// The order is the same where almost no entry version is in memory.
func TestEvsReplayOrderFindsWhatItSpilled(t *testing.T) {
	store := newEvsTestStore(t)
	for seed := range uint64(20) {
		paths, err := newEvsReplayOrderPaths(store, 3)
		if err != nil {
			t.Fatal(err)
		}
		test := &evsReplayOrderTest{
			t: t, random: rand.New(rand.NewPCG(seed, 4)), source: map[Id]*evsReplayOrderTestRef{}, arrived: map[Id]*evsReplayOrderTestRef{},
			paths: paths,
		}
		test.commit(200)
		if err := test.replay(0, true); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if evsReplayOrderPathFiles(t, store) == 0 {
			t.Fatalf("seed %d: nothing went to a file", seed)
		}
		paths.close()
	}
}
