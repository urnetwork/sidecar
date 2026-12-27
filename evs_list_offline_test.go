//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Lists away from the store's holder (evs_list_offline.go; §11.11's offline row, D-EVS-76; QD-1886):
//
//	cache    a directory this device listed online lists from the cache while the holder is away, its names as listed
//	         and EvsListing.Offline naming the holder; a directory with no listing of its own whose parent's listing
//	         shows no such name is absent; one whose parent shows it, a listing asked fresh, by version or with its
//	         settings, and a listing once this device learns of an ERASE, once its read record is gone or from another
//	         store all answer EVS_HOLDER_OFFLINE at once
//	queue    a listing made before a push of this device's own is the holder's to give; this device's waiting changes
//	         lie over the cached listing, a write adding its name, a removal taking it and a write below a new name
//	         making it a directory, and a directory only the queue made lists its names; once the holder is back and
//	         the queue delivered, the holder's listing says the same
//
// The holder is evs_queue_test.go's stand-in. Synthetic values only.

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Fails t unless err is EVS_HOLDER_OFFLINE naming holder.
func evsListOfflineTestRequireOffline(t *testing.T, what string, err error, holder *evsQueueTestHolder) {
	t.Helper()
	offline, ok := EvsHolderOfflineOf(err)
	if !ok || !errors.Is(err, ErrEvsHolderOffline) || offline.HolderId != holder.holderId || offline.Holder != "desk" {
		t.Fatalf("%s: %v", what, err)
	}
}

// The cache row (see the file header).
func TestEvsListOfflineServesTheCachedListingWhileTheHolderIsAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := t.Context()
	repo := writer.repo
	for _, path := range []string{"seed.txt", "notes/a.txt", "notes/b.txt", "notes/sub/c.txt"} {
		writer.commit(t, path, []byte(path))
	}
	online, err := repo.List(ctx, &EvsReadArgs{Path: "notes"})
	if err != nil || evsTestListedNames(online) != "a.txt,b.txt,sub" || online.Offline != nil {
		t.Fatalf("notes online: %+v %v", online, err)
	}
	if root, err := repo.List(ctx, &EvsReadArgs{Path: ""}); err != nil || evsTestListedNames(root) != "notes,seed.txt" {
		t.Fatalf("the root online: %+v %v", root, err)
	}

	writer.holder.goAway()
	away, err := repo.List(ctx, &EvsReadArgs{Path: "notes"})
	if err != nil || evsTestListedNames(away) != "a.txt,b.txt,sub" || away.HeadVersion != online.HeadVersion {
		t.Fatalf("notes away: %+v %v", away, err)
	}
	if away.Offline == nil || away.Offline.HolderId != writer.holder.holderId || away.Offline.Holder != "desk" || away.Offline.CachedAt.IsZero() {
		t.Fatalf("notes away is not named the cache's: %+v", away.Offline)
	}
	// a device that knows it is out shows no names either
	writer.test.client.args.Out = func() bool { return true }
	if gone, err := repo.List(ctx, &EvsReadArgs{Path: "notes"}); !errors.Is(err, ErrSidecarServiceTokenNoClient) || gone != nil {
		t.Fatalf("a removed device lists %+v: %v", gone, err)
	}
	writer.test.client.args.Out = nil
	kinds := map[string]protocol.EvsEntryKind{}
	for _, entry := range away.Entries {
		kinds[string(entry.Name)] = entry.Kind
	}
	if kinds["a.txt"] != protocol.EvsEntryKind_EVS_ENTRY_FILE || kinds["sub"] != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
		t.Fatalf("the kinds away: %v", kinds)
	}
	// absent as the parent's listing shows
	for _, path := range []string{"notes/none", "other"} {
		if _, err := repo.List(ctx, &EvsReadArgs{Path: path}); !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("%s away: %v", path, err)
		}
	}
	// the holder's alone: a directory the parent shows that was never listed, and a fresh, numbered or settings listing
	_, err = repo.List(ctx, &EvsReadArgs{Path: "notes/sub"})
	evsListOfflineTestRequireOffline(t, "a directory never listed", err, writer.holder)
	for what, args := range map[string]*EvsReadArgs{
		"a fresh listing":         {Path: "notes", Fresh: true},
		"a listing by version":    {Path: "notes", Version: 1},
		"a listing with settings": {Path: "notes", Settings: true},
	} {
		_, err := repo.List(ctx, args)
		evsListOfflineTestRequireOffline(t, what, err, writer.holder)
	}

	// the directory's read record gone, as an eviction leaves it: the holder must say what it holds
	record, ok, err := client.pins.ReadRecord(writer.world.repoId, writer.world.refId, "notes")
	if err != nil || !ok {
		t.Fatalf("notes' record %+v %v %v", record, ok, err)
	}
	if err := client.pins.DropReadRecords(writer.world.repoId, []*EvsReadRecord{record}); err != nil {
		t.Fatal(err)
	}
	_, err = repo.List(ctx, &EvsReadArgs{Path: "notes"})
	evsListOfflineTestRequireOffline(t, "a listing whose read record is gone", err, writer.holder)

	// the root lists until this device learns of an ERASE
	if root, err := repo.List(ctx, &EvsReadArgs{Path: ""}); err != nil || evsTestListedNames(root) != "notes,seed.txt" || root.Offline == nil {
		t.Fatalf("the root away: %+v %v", root, err)
	}
	erasure := &EvsPin{RepoId: writer.world.repoId, RefId: EvsErasureRefId(writer.world.repoId), Version: 1, Chain: [32]byte{1}}
	if err := client.pins.Raise(erasure); err != nil {
		t.Fatal(err)
	}
	_, err = repo.List(ctx, &EvsReadArgs{Path: ""})
	evsListOfflineTestRequireOffline(t, "a listing made before an erasure this device learned of", err, writer.holder)
	// and a parent so refused says nothing of its children's absence
	_, err = repo.List(ctx, &EvsReadArgs{Path: "other"})
	evsListOfflineTestRequireOffline(t, "an absence the refused root showed", err, writer.holder)
}

// A path the holder said is not there stays so while it is away, with no listing of its parent held: a mailbox's list
// asks for families the mailbox may never have had. A later listing that shows the name takes that back, as this
// device's own push does.
func TestEvsListOfflineKeepsAVerifiedAbsence(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	ctx := t.Context()
	repo := writer.repo
	writer.commit(t, "i/202612/0", []byte("entry"))
	if listing, err := repo.List(ctx, &EvsReadArgs{Path: "i"}); err != nil || evsTestListedNames(listing) != "202612" {
		t.Fatalf("i online: %+v %v", listing, err)
	}
	if _, err := repo.List(ctx, &EvsReadArgs{Path: "r"}); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("r online: %v", err)
	}

	writer.holder.goAway()
	if listing, err := repo.List(ctx, &EvsReadArgs{Path: "i"}); err != nil || evsTestListedNames(listing) != "202612" {
		t.Fatalf("i away: %+v %v", listing, err)
	}
	if _, err := repo.List(ctx, &EvsReadArgs{Path: "r"}); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("r away: %v", err)
	}
	_, err := repo.List(ctx, &EvsReadArgs{Path: "f"})
	evsListOfflineTestRequireOffline(t, "a path never asked for", err, writer.holder)

	writer.holder.comeBack()
	writer.commit(t, "r/202612/0", []byte("reference"))
	writer.holder.goAway()
	if listing, err := repo.List(ctx, &EvsReadArgs{Path: "r"}); err != nil || evsTestListedNames(listing) != "202612" || listing.Offline == nil {
		t.Fatalf("r away, an absence this device's own push ended: %+v %v", listing, err)
	}

	writer.holder.comeBack()
	if listing, err := repo.List(ctx, &EvsReadArgs{Path: "r"}); err != nil || evsTestListedNames(listing) != "202612" {
		t.Fatalf("r online again: %+v %v", listing, err)
	}
	writer.holder.goAway()
	if listing, err := repo.List(ctx, &EvsReadArgs{Path: "r"}); err != nil || evsTestListedNames(listing) != "202612" || listing.Offline == nil {
		t.Fatalf("r away again: %+v %v", listing, err)
	}
}

// A listing made from one store is not another's: a holder can serve a different store after a move, under the same
// sidecar_id.
func TestEvsListOfflineDoesNotServeAnotherStoresListing(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	ctx := t.Context()
	writer.commit(t, "notes/a.txt", []byte("a"))
	if listing, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"}); err != nil || evsTestListedNames(listing) != "a.txt" {
		t.Fatalf("notes online: %+v %v", listing, err)
	}
	moved := &evsQueueTestHolder{next: writer.holder.next, holderId: writer.holder.holderId, genesis: [32]byte{2}}
	moved.goAway()
	endpoint := StorageEndpoint{Url: "https://evs.example", Transport: moved, PeerAuthenticated: true}
	if err := writer.test.client.SetStoreEndpoint(endpoint); err != nil {
		t.Fatal(err)
	}
	_, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"})
	evsListOfflineTestRequireOffline(t, "another store's listing", err, moved)
}

// The files this device's own pushes wrote and removed since a directory was listed lie over its listing while the holder
// is away, and a push to one directory leaves another's to be read. A listing made before a push the client does not
// remember, or before one whose paths it was not told, is the holder's to give.
func TestEvsListOfflineLaysThisDevicesOwnPushesOverTheCachedListing(t *testing.T) {
	for _, bounded := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		client := writer.test.client
		ctx := t.Context()
		if bounded {
			client.settings.OwnChangeCount = 1
		}
		writer.server.know("none")
		for _, path := range []string{"notes/a.txt", "notes/b.txt", "mail/x.txt"} {
			writer.commit(t, path, []byte(path))
		}
		requireListed := func(what string, path string, names string, offline bool) {
			t.Helper()
			listing, err := writer.repo.List(ctx, &EvsReadArgs{Path: path})
			if err != nil || evsTestListedNames(listing) != names || (listing.Offline != nil) != offline {
				t.Fatalf("bounded %t, %s, %s: %+v %v", bounded, what, path, listing, err)
			}
		}
		requireListed("online", "notes", "a.txt,b.txt", false)
		requireListed("online", "mail", "x.txt", false)
		if _, err := writer.repo.List(ctx, &EvsReadArgs{Path: "none"}); !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("none online: %v", err)
		}
		// more past the listings than the bounded client remembers
		writer.commit(t, "notes/c.txt", []byte("c"))
		writer.commit(t, "notes/a.txt", nil)
		writer.commit(t, "notes/sub/d.txt", []byte("d"))
		writer.commit(t, "none/e.txt", []byte("e"))
		writer.holder.goAway()
		if bounded {
			for _, path := range []string{"notes", "mail", "none"} {
				_, err := writer.repo.List(ctx, &EvsReadArgs{Path: path})
				evsListOfflineTestRequireOffline(t, path+", listed before a push the client does not remember", err, writer.holder)
			}
			continue
		}
		requireListed("away", "notes", "b.txt,c.txt,sub", true)
		requireListed("away", "mail", "x.txt", true)
		// one listed as absent, and one that only this device's own push made
		requireListed("away", "none", "e.txt", true)
		requireListed("away", "notes/sub", "d.txt", true)

		// another device's file, which this one learned of as it wrote its own beside it and has not listed
		writer.holder.comeBack()
		requireListed("back online", "notes", "b.txt,c.txt,sub", false)
		remembered := client.epochs.ownChanges
		client.epochs.ownChanges = map[evsRefKey]*evsOwnChanges{}
		writer.commit(t, "notes/f.txt", []byte("f"))
		client.epochs.ownChanges = remembered
		writer.commit(t, "notes/g.txt", []byte("g"))
		writer.commit(t, "notes/h.txt", []byte("h"))
		writer.holder.goAway()
		_, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"})
		evsListOfflineTestRequireOffline(t, "a listing made before another device's file", err, writer.holder)
		requireListed("away again", "mail", "x.txt", true)

		// a push whose paths are not told
		version := client.epochs.committedVersion(writer.world.repoId, writer.world.refId)
		client.epochs.noteCommitted(writer.world.repoId, writer.world.refId, version+1)
		_, err = writer.repo.List(ctx, &EvsReadArgs{Path: "mail"})
		evsListOfflineTestRequireOffline(t, "a listing made before a push of paths not told", err, writer.holder)

		// a reseed below it takes both the push and the files past the reseed's head
		client.epochs.forgetAbove(writer.world.repoId, writer.world.refId, version-1)
		if own, ok := client.epochs.ownChangesAfter(writer.world.repoId, writer.world.refId, version-1); !ok || len(own) != 0 {
			t.Fatalf("past a reseed the client remembers %d own changes, %t", len(own), ok)
		}
	}
}

// The queue row (see the file header).
func TestEvsListOfflineLaysTheQueueOverTheCachedListing(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := t.Context()
	writer.commit(t, "notes/a.txt", []byte("a"))
	writer.commit(t, "notes/b.txt", []byte("b"))
	if listing, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"}); err != nil || evsTestListedNames(listing) != "a.txt,b.txt" {
		t.Fatalf("notes online: %+v %v", listing, err)
	}
	writer.commit(t, "notes/c.txt", []byte("c"))
	if listing, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"}); err != nil || evsTestListedNames(listing) != "a.txt,b.txt,c.txt" {
		t.Fatalf("notes online again: %+v %v", listing, err)
	}

	writer.holder.goAway()
	writer.queue(t, "notes/d.txt", []byte("d"), 1, nil)
	writer.queue(t, "notes/a.txt", nil, 2, nil)
	writer.queue(t, "notes/new/e.txt", []byte("e"), 3, nil)
	away, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"})
	if err != nil || evsTestListedNames(away) != "b.txt,c.txt,d.txt,new" || away.Offline == nil {
		t.Fatalf("notes away: %+v %v", away, err)
	}
	for _, entry := range away.Entries {
		want := protocol.EvsEntryKind_EVS_ENTRY_FILE
		if string(entry.Name) == "new" {
			want = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		}
		if entry.Kind != want {
			t.Fatalf("%s away is kind %v", entry.Name, entry.Kind)
		}
	}
	// a directory only the queue made
	if listing, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes/new"}); err != nil || evsTestListedNames(listing) != "e.txt" || listing.Offline == nil {
		t.Fatalf("notes/new away: %+v %v", listing, err)
	}
	if _, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes/none"}); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("notes/none away: %v", err)
	}

	// back: delivered, the holder's listing the same
	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	back, err := writer.repo.List(ctx, &EvsReadArgs{Path: "notes"})
	if err != nil || evsTestListedNames(back) != "b.txt,c.txt,d.txt,new" || back.Offline != nil {
		t.Fatalf("notes once delivered: %+v %v", back, err)
	}
}
