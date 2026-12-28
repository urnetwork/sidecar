//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageMigrationStagedIndexRepairsItsPendingRow(t *testing.T) {
	store := newEvsTestStore(t)
	staged, err := openEvsMigrationStaged(store)
	if err != nil {
		t.Fatal(err)
	}
	one, two := sha256.Sum256([]byte("one")), sha256.Sum256([]byte("two"))
	for range 2 {
		if err := staged.note(one[:], true); err != nil || staged.count != 1 {
			t.Fatalf("the first segment: count %d, %v", staged.count, err)
		}
	}
	// a process loss after the numbered row, and one after the mark
	for _, isMarked := range []bool{false, true} {
		if err := aclPrefixWriteStoreFile(store, evsMigrationStagedOrderName(2), two[:]); err != nil {
			t.Fatal(err)
		}
		if isMarked {
			if err := aclPrefixWriteStoreFile(store, evsMigrationStagedName(two[:]), []byte{1}); err != nil {
				t.Fatal(err)
			}
		}
		if err := evsMigrationWriteVersion(store, evsMigrationStagedCountKey, 1); err != nil {
			t.Fatal(err)
		}
		if staged, err = openEvsMigrationStaged(store); err != nil || staged.count != 2 {
			t.Fatalf("marked %t: the restart did not complete the pending row: %+v, %v", isMarked, staged, err)
		}
		if err := staged.note(two[:], true); err != nil || staged.count != 2 {
			t.Fatalf("marked %t: a retry appended again: count %d, %v", isMarked, staged.count, err)
		}
		if segmentId, found, err := staged.numbered(2); err != nil || !found || segmentId != two {
			t.Fatalf("marked %t: the second row: %x, %t, %v", isMarked, segmentId, found, err)
		}
	}
}

// Whatever number of staged segments is held in memory at once, a lost one is named, and so is one whose bytes changed. A
// list that names one twice doesn't stand in for another.
func TestStorageStagedCheckNamesALostSegment(t *testing.T) {
	run, repo, _, copied := newTestSecondTogether(t)
	mirror, _ := testSecondReplay(t, run, repo)
	segments := []*protocol.EvsListedObject{}
	for i := range 5 {
		digest := sha256.Sum256(fmt.Appendf(nil, "segment %d", i))
		name, err := EvsMirrorSegmentKey(digest[:]).Name()
		if err != nil {
			t.Fatal(err)
		}
		segments = append(segments, &protocol.EvsListedObject{Key: name, ByteCount: 9, Sha256: digest[:]})
	}
	testNoteStaged(t, mirror, segments...)
	slices.SortFunc(segments, func(a *protocol.EvsListedObject, b *protocol.EvsListedObject) int {
		return strings.Compare(a.GetKey(), b.GetKey())
	})
	for _, chunkCount := range []int{0, 1, 2, 5, 100} {
		missing := func(objects []*protocol.EvsListedObject) string {
			t.Helper()
			copied.set(func() { copied.objects = objects })
			check := &storageStagedCheck{store: mirror.store, chunkCount: chunkCount}
			for _, object := range objects {
				if err := check.see(object); err != nil {
					t.Fatal(err)
				}
			}
			key, err := check.missing(t.Context(), run.move.destination, repo.RepoId)
			if err != nil {
				t.Fatal(err)
			}
			return key
		}
		if key := missing(segments); key != "" {
			t.Errorf("%d at once, nothing lost: %s", chunkCount, key)
		}
		for i, lost := range segments {
			without := slices.Delete(slices.Clone(segments), i, i+1)
			if key := missing(without); key != lost.GetKey() {
				t.Errorf("%d at once, without %s: %q", chunkCount, lost.GetKey(), key)
			}
			if key := missing(append([]*protocol.EvsListedObject{without[0]}, without...)); key != lost.GetKey() {
				t.Errorf("%d at once, one listed twice, without %s: %q", chunkCount, lost.GetKey(), key)
			}
			changed := slices.Clone(segments)
			changed[i] = &protocol.EvsListedObject{Key: lost.GetKey(), ByteCount: 9, Sha256: segments[(i+1)%5].GetSha256()}
			if key := missing(changed); key != lost.GetKey() {
				t.Errorf("%d at once, other bytes under %s: %q", chunkCount, lost.GetKey(), key)
			}
		}
	}
}
