//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A mailbox over the stand-in evs, which serves one ref and so no erasure ref: what the ref holds is said here while
// its holder is reached, and the repo itself answers once it is not.
type testMailHolderStore struct {
	*mailEvsStore
	erasures []*EvsErasure
	away     bool
	// keeps what an online read gives in the device's cache, as EvsRepo.ReadErasures does
	keeps bool
}

func (self *testMailHolderStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	if self.away {
		return self.mailEvsStore.Erasures(ctx, afterVersion)
	}
	if self.keeps {
		version := uint64(len(self.erasures))
		head := &EvsVerifiedHead{RepoId: self.repo.repoId, RefId: EvsErasureRefId(self.repo.repoId), Version: version, Chain: [32]byte{byte(version)}}
		evsErasuresCache(self.repo)(head, 0, self.erasures)
	}
	return self.erasures, nil
}

// A device whose mailbox another device holds lists it while that one is away, as it last read it (B3's and B4's
// offline rows): a personal mailbox that has no group's reference and no flag yet among them. The list keeps out what
// the device knew to be erased, and is withheld where it cannot know.
func TestMailViewListsWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := &testMailHolderStore{mailEvsStore: newMailEvsStore(writer.repo, nil, nil)}
	november, december := MailYearMonth(202611), MailYearMonth(202612)
	writer.server.know(MailIndexPath(november, 0), MailIndexPath(december, 0))
	testMailAppend(t, store, testMailIndexEntry(1, testMailDayMillis(november, 2)), testMailIndexEntry(2, testMailDayMillis(december, 1)),
		testMailIndexEntry(3, testMailDayMillis(december, 2)))
	erased := testMailIndexEntry(3, 0).GetId()
	note := mailErasureNote([]mailErasedMessage{{Month: december, MessageId: Id(erased)}}, nil)
	store.erasures = []*EvsErasure{{Version: 1, ErasureId: NewId(), Note: note}}
	setAway := func(away bool) {
		store.away = away
		if away {
			writer.holder.goAway()
		} else {
			writer.holder.comeBack()
		}
	}
	view := testMailView(store, nil, nil)
	list := func(what string) {
		t.Helper()
		// the kept months go, as they do when the app opens the folder again
		view.InvalidateMonth(november)
		view.InvalidateMonth(december)
		entries, unreadable := testMailListAll(t, view, MailFolderInbox, "", 100)
		if got := testMailEntryNumbers(entries); !slices.Equal(got, []uint64{2, 1}) || unreadable != 0 {
			t.Fatalf("%s: listed %v, %d unreadable", what, got, unreadable)
		}
	}
	refused := func(what string, view *MailView) {
		t.Helper()
		if page, err := view.List(context.Background(), &MailListArgs{Folder: MailFolderInbox}); !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("%s: listed %+v, %v, want %v", what, page, err, ErrEvsHolderOffline)
		}
	}
	list("online")
	setAway(true)
	list("with the holder away")
	refused("a view that never read the erasure ref", testMailView(store, nil, nil))

	learned := &EvsPin{RepoId: writer.repo.repoId, RefId: EvsErasureRefId(writer.repo.repoId), Version: 2, Chain: [32]byte{2}}
	if err := writer.repo.client.pins.Raise(learned); err != nil {
		t.Fatal(err)
	}
	refused("past an erasure the device learned of and the view did not read", view)
	setAway(false)
	list("back online")
}

// An app closed and opened again while the holder is away lists the mail it listed before, without the message it knew
// to be erased, from what its cache keeps; and no longer once the device learns of an erasure the cache does not hold.
func TestMailViewListsAfterARestartWhileTheHolderIsAway(t *testing.T) {
	december := MailYearMonth(202612)
	for _, erasureCount := range []int{0, 1} {
		writer := newEvsQueueTestWriter(t)
		store := &testMailHolderStore{mailEvsStore: newMailEvsStore(writer.repo, nil, nil), keeps: true}
		writer.server.know(MailIndexPath(december, 0))
		testMailAppend(t, store, testMailIndexEntry(1, testMailDayMillis(december, 1)), testMailIndexEntry(2, testMailDayMillis(december, 2)))
		want := []uint64{2, 1}
		if erasureCount == 1 {
			note := mailErasureNote([]mailErasedMessage{{Month: december, MessageId: Id(testMailIndexEntry(2, 0).GetId())}}, nil)
			store.erasures = []*EvsErasure{{Version: 1, ErasureId: NewId(), Note: note}}
			pin := &EvsPin{RepoId: writer.repo.repoId, RefId: EvsErasureRefId(writer.repo.repoId), Version: 1, Chain: [32]byte{1}}
			if err := writer.repo.client.pins.Raise(pin); err != nil {
				t.Fatal(err)
			}
			want = []uint64{1}
		}
		list := func(what string, view *MailView) {
			t.Helper()
			entries, unreadable := testMailListAll(t, view, MailFolderInbox, "", 100)
			if got := testMailEntryNumbers(entries); !slices.Equal(got, want) || unreadable != 0 {
				t.Fatalf("%d erasures, %s: listed %v, %d unreadable", erasureCount, what, got, unreadable)
			}
		}
		list("online", testMailView(store, nil, nil))
		writer.holder.goAway()
		writer.restart(t)
		reopened := testMailView(&testMailHolderStore{mailEvsStore: newMailEvsStore(writer.repo, nil, nil), away: true}, nil, nil)
		list("opened again with the holder away", reopened)

		learned := &EvsPin{
			RepoId: writer.repo.repoId, RefId: EvsErasureRefId(writer.repo.repoId), Version: uint64(erasureCount) + 1, Chain: [32]byte{9},
		}
		if err := writer.repo.client.pins.Raise(learned); err != nil {
			t.Fatal(err)
		}
		if page, err := reopened.List(t.Context(), &MailListArgs{Folder: MailFolderInbox}); !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("past an erasure the cache does not hold: listed %+v, %v", page, err)
		}
	}
}
