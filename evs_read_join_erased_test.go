//go:build !js && !ios_extension

// Shared reads beside an ERASE (evs_read_join_test.go), apart since js builds none of evs_export_erased_test.go's world.

package sidecar

import (
	"errors"
	"testing"
)

// An erased version is never served: a file keyed in a slot is read whole each time and joined by nobody, so one read
// while an earlier read of it is still on its way, begun after its key was destroyed, answers erased.
func TestEvsAnErasedVersionIsNeverShared(t *testing.T) {
	world, reader, counts := newEvsTestSharedWorld(t, []byte("beside it"))
	slotId := evsTestId("erased slot")
	world.push(&evsTestChange{path: "docs/keyed.md", content: evsTestContent("keyed", 50*1024), segment: true, slotId: &slotId})
	repo := reader.client.Repo(world.repoId)
	args := &EvsReadArgs{Path: "docs/keyed.md"}
	for range 2 {
		if _, _, err := evsTestSharedRead(t.Context(), repo, args); err != nil {
			t.Fatal(err)
		}
	}
	evsTestRequireReads(t, "two reads of a file with a slot", counts.take(), map[evsTestReadKind]int{evsTestReadsPath: 2, evsTestReadsContent: 2})
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	earlier := evsTestBeginRead(t.Context(), repo, args)
	<-entered
	evsTestEraseJudged(t, EvsErasedKey{SlotId: slotId})
	world.eraseSlotKey(t, slotId)
	if read, _, err := evsTestSharedRead(t.Context(), repo, args); !errors.Is(err, ErrEvsErased) || len(read) != 0 {
		t.Fatalf("a read after the ERASE: %d bytes, %v", len(read), err)
	}
	release()
	<-earlier
	if read, _, err := evsTestSharedRead(t.Context(), repo, args); !errors.Is(err, ErrEvsErased) || len(read) != 0 {
		t.Fatalf("a read after both: %d bytes, %v", len(read), err)
	}
}
