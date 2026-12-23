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
}

func (self *testMailHolderStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	if self.away {
		return self.mailEvsStore.Erasures(ctx, afterVersion)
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
