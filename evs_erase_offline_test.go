//go:build !js && !sidecar_http && !ios_extension

package sidecar

// A repo's erasures read again with its store's holder away (evs_erase_offline.go).

import (
	"errors"
	"testing"
)

// A read of an erasure ref that no ERASE was ever pushed to is kept as read, so that a device started again away from its
// store's holder knows that nothing it lists was erased. ReadErasures itself still answers for the holder alone.
func TestEvsErasuresOfARefWithNoneAreKept(t *testing.T) {
	world := newEvsTestWorld(t)
	world.nothingErased = true
	world.push(&evsTestChange{path: "a.txt", content: []byte("a")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	repo := reader.client.Repo(world.repoId)
	if erasures, err := repo.ReadErasures(t.Context(), 0); err != nil || len(erasures) != 0 {
		t.Fatalf("online: %v %v", erasures, err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	_, err := repo.ReadErasures(t.Context(), 0)
	offline, ok := EvsHolderOfflineOf(err)
	if !ok {
		t.Fatalf("a read of the ref away from the holder: %v", err)
	}
	if erasures, err := repo.cachedErasures(offline); err != nil || len(erasures) != 0 {
		t.Fatalf("away: %v %v", erasures, err)
	}
	learned := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	if err := reader.client.pins.Raise(learned); err != nil {
		t.Fatal(err)
	}
	if erasures, err := repo.cachedErasures(offline); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("past an erasure this device learned of: %v %v", erasures, err)
	}
}

// What the cache keeps is the whole ref or nothing: a read on from a version is laid over the kept read of that very head,
// and a read of another history, or one past a version the cache never held, leaves what is kept as it is.
func TestEvsErasuresAreKeptWhole(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client, repo := writer.test.client, writer.repo
	refId := EvsErasureRefId(repo.repoId)
	head := func(version uint64, chain byte, from uint64, fromChain byte) *EvsVerifiedHead {
		return &EvsVerifiedHead{RepoId: repo.repoId, RefId: refId, Version: version, Chain: [32]byte{chain}, FromVersion: from, fromChain: [32]byte{fromChain}}
	}
	erasure := func(version uint64) *EvsErasure {
		return &EvsErasure{Version: version, ErasureId: evsTestId("an erasure"), Note: []byte{byte(version)}, Complete: version == 3,
			Keys: []*EvsErasedKey{{SlotId: evsTestId("a slot")}}}
	}
	offline := &EvsHolderOfflineError{HolderId: writer.holder.holderId}
	kept := func(what string, versions ...uint64) {
		t.Helper()
		erasures, err := repo.cachedErasures(offline)
		if len(versions) == 0 {
			if !errors.Is(err, ErrEvsHolderOffline) {
				t.Fatalf("%s: %v %v", what, erasures, err)
			}
			return
		}
		if err != nil || len(erasures) != len(versions) {
			t.Fatalf("%s: %d erasures, %v", what, len(erasures), err)
		}
		for index, version := range versions {
			got := erasures[index]
			if got.Version != version || got.ErasureId != evsTestId("an erasure") || string(got.Note) != string([]byte{byte(version)}) ||
				got.Complete != (version == 3) || got.Keys != nil {
				t.Fatalf("%s: erasure %d is %+v", what, index, got)
			}
		}
	}
	pin := func(version uint64, chain byte) {
		t.Helper()
		if err := client.pins.Raise(&EvsPin{RepoId: repo.repoId, RefId: refId, Version: version, Chain: [32]byte{chain}}); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(head *EvsVerifiedHead, after uint64, erasures ...*EvsErasure) {
		evsErasuresCache(repo)(head, after, erasures)
	}

	pin(2, 2)
	keep(head(2, 2, 1, 1), 1, erasure(2))
	kept("a read past a version never kept")
	keep(head(2, 2, 0, 0), 0, erasure(1), erasure(2))
	kept("a whole read", 1, 2)
	writer.restart(t)
	client, repo = writer.test.client, writer.repo
	kept("started again", 1, 2)
	pin(3, 3)
	kept("past an erasure learned of")
	keep(head(3, 3, 2, 7), 2, erasure(3))
	kept("a read on from another history")
	keep(head(3, 3, 2, 2), 2, erasure(3))
	kept("a read on from what is kept", 1, 2, 3)
	other := *offline
	other.HolderId = evsTestId("another holder")
	if _, err := repo.cachedErasures(&other); !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("another holder's absence: %v", err)
	}
}

// An ERASE that nothing shows was an admin's is answered as one, away from the holder and after a restart too, and what
// this device judged anew of the same erasures replaces what it kept.
func TestEvsErasuresKeepWhetherTheyCount(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	refId := EvsErasureRefId(writer.repo.repoId)
	offline := &EvsHolderOfflineError{HolderId: writer.holder.holderId}
	if err := writer.test.client.pins.Raise(&EvsPin{RepoId: writer.repo.repoId, RefId: refId, Version: 2, Chain: [32]byte{2}}); err != nil {
		t.Fatal(err)
	}
	keep := func(unchecked ...bool) {
		head := &EvsVerifiedHead{RepoId: writer.repo.repoId, RefId: refId, Version: 2, Chain: [32]byte{2}}
		erasures := []*EvsErasure{}
		for index, is := range unchecked {
			erasures = append(erasures, &EvsErasure{Version: uint64(index) + 1, ErasureId: evsTestId("an erasure"), Unchecked: is})
		}
		evsErasuresCache(writer.repo)(head, 0, erasures)
	}
	kept := func(when string, unchecked ...bool) {
		t.Helper()
		erasures, err := writer.repo.cachedErasures(offline)
		if err != nil || len(erasures) != len(unchecked) {
			t.Fatalf("%s: %d erasures, %v", when, len(erasures), err)
		}
		for index, is := range unchecked {
			if erasures[index].Unchecked != is {
				t.Errorf("%s: erasure %d reads unchecked %t", when, index+1, erasures[index].Unchecked)
			}
		}
	}
	keep(true, false)
	kept("as read", true, false)
	writer.restart(t)
	kept("started again", true, false)
	keep(true, true)
	kept("once the second one's signer counts no more", true, true)
	keep(false, false)
	kept("once both are judged an admin's", false, false)
}
