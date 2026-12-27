//go:build !ios_extension

// The evs binding's read of the cards ref's index erasure set (DirectoryEvsCards.CardsErasedVersions) on the stand-in
// evs: whose version of the set counts (§11.14's cut row), and its read of a phone's planned card.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A set a CUT wrote goes on counting once the admin who signed it administers the directory no more, so a member's card
// that was removed comes back and leaves out what that admin erased. One no CUT wrote counts as long as its signer
// administers it.
func TestDirectoryCardsErasureSetCountsOnceItsAdminHasGone(t *testing.T) {
	ctx := t.Context()
	writer, _, _ := newEvsTestDropPusher(t)
	writer.world.otherRef(DirectoryCardsRefName())
	writer.test.client.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
		for _, planned := range plan.Paths {
			writer.server.know(planned.Path)
		}
		return nil
	})
	t.Cleanup(func() { writer.test.client.SetWritePlanHook(nil) })
	if _, err := writer.repo.WritePaths(ctx, &EvsWritePathsArgs{
		RefName: DirectoryCardsRefName(), Writes: []*EvsPathWrite{{Path: "notes", Content: bytes.NewReader([]byte("a card"))}},
	}); err != nil {
		t.Fatal(err)
	}
	cards, err := NewDirectoryEvsCards(&DirectoryEvsCardsArgs{Client: writer.test.client})
	if err != nil {
		t.Fatal(err)
	}
	store := newIndexEvsStore(writer.repo, DirectoryCardsRefName(), false)
	refId, err := store.refId(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repoKey, err := writer.gkm.CurrentRepoKey(ctx, writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		t.Fatal(err)
	}
	names := [][]byte{[]byte("an erased item"), []byte("another item")}
	key, err := indexDocKey(refKey, refId, names[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(kind indexPushKind, version uint64) {
		t.Helper()
		listing, err := store.fileVersions(ctx, refId, []string{indexErasureSetPath(false)})
		if err != nil {
			t.Fatal(err)
		}
		files, head := listing.files, listing.head
		file := &indexPushFile{path: indexErasureSetPath(false), plaintext: testSmallFile(t, &protocol.IndexErasureSet{
			Erasures: []*protocol.IndexErasure{{
				ErasureId: evsTestId("erasure").Bytes(), EraserSidecarId: writer.world.signer.sidecarId.Bytes(), Epoch: 1,
				Docs: []*protocol.IndexErased{{DocKey: key[:], Version: version}},
			}},
		})}
		if len(files) == 1 {
			file.replaces = files[0].version
		}
		if _, err := store.Commit(ctx, &indexPush{
			pushId: NewId(), kind: kind, baseVersion: head.version, indexEpoch: head.indexEpoch,
			signedTimeMs: writer.test.clock.Now().UnixMilli(), files: []*indexPushFile{file},
		}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(admin bool) ([]uint64, error) {
		return cards.CardsErasedVersions(ctx, writer.world.repoId, &DirectoryCardsErasedArgs{
			Names: names, IsAdmin: func(Id) bool { return admin },
		})
	}

	commit(indexPushCut, 3)
	for _, admin := range []bool{true, false} {
		if versions, err := read(admin); err != nil || !slices.Equal(versions, []uint64{3, 0}) {
			t.Errorf("a set a CUT wrote, its signer an admin now %t: %v %v", admin, versions, err)
		}
	}
	commit(indexPushIndex, 4)
	if versions, err := read(true); err != nil || !slices.Equal(versions, []uint64{4, 0}) {
		t.Errorf("a set no CUT wrote, its signer an admin: %v %v", versions, err)
	}
	if versions, err := read(false); !errors.Is(err, ErrDirectoryCardReturnUnchecked) {
		t.Errorf("a set no CUT wrote, its signer no admin: %v %v", versions, err)
	}
}

// A phone opening the card it budgeted while an import takes the cards ref back, after the read took the ref's head and
// before it has the card's content: the card is read again. One the export held opens, and one written after it is
// replaced, which has the phone list the cards again. Both ended as a stale read.
func TestDirectoryPlannedCardIsReadAgainAfterAnImport(t *testing.T) {
	for _, lost := range []bool{false, true} {
		world := newEvsTestWorld(t).otherRef(DirectoryCardsRefName())
		path := DirectoryCardPath(evsTestId("a writer"))
		planned := world.push(&evsTestChange{path: path, content: []byte("a card of the export"), segment: true})
		check := &evsImportedTestCase{
			world: world, site: &evsImportedTestSite{world: world}, admin: evsMovedTestAdmin(world), export: world.snapshot(),
			at: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
		}
		check.version, check.chain = world.head()
		pathVersion := uint64(1)
		if lost {
			pathVersion, planned = 2, world.push(&evsTestChange{path: path, content: []byte("a card after the export"), segment: true})
		} else {
			world.push(&evsTestChange{path: DirectoryCardPath(evsTestId("another writer")), content: []byte("another card")})
		}
		// evs answers a path with none of its segments, which the read then asks for in a round of its own
		device := evsTestReaderThrough(t, world, &evsNamedObjectsOnly{t: t, handler: check.site}, newEvsTestStore(t), world.gkm, evsTestId("device"))
		cards, err := NewDirectoryEvsCards(&DirectoryEvsCardsArgs{Client: device.client})
		if err != nil {
			t.Fatal(err)
		}
		var fetched atomic.Bool
		world.beforeRead = func(read *protocol.EvsReadRequest) {
			if len(read.GetRanges()) != 0 && fetched.CompareAndSwap(false, true) {
				check.bringBack(t, check.admin)
			}
		}
		content, err := cards.ReadPlannedCard(t.Context(), world.repoId, &DirectoryCardFile{
			Path: path, Version: pathVersion, PushVersion: planned, SignerSidecarId: world.signer.sidecarId,
		})
		if !fetched.Load() || check.site.asks() == 0 {
			t.Errorf("lost %t: the content was fetched in no round of its own, or the import never asked for", lost)
		}
		switch {
		case lost:
			if !errors.Is(err, ErrEvsCollected) || content != nil {
				t.Errorf("a card the import lost: %q %v", content, err)
			}
		case err != nil || string(content) != "a card of the export":
			t.Errorf("a card the export held: %q %v", content, err)
		}
		if alarms := evsImportedTestAlarms(device); alarms != 0 {
			t.Errorf("lost %t: %d alarms", lost, alarms)
		}
	}
}
