//go:build !ios_extension

// The evs binding's read of the cards ref's index erasure set (DirectoryEvsCards.CardsErasedVersions) on the stand-in
// evs: whose version of the set counts (§11.14's cut row).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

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
		files, head, err := store.fileVersions(ctx, refId, []string{indexErasureSetPath(false)})
		if err != nil {
			t.Fatal(err)
		}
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
