//go:build sidecar_testhooks && !ios_extension

package sidecar

// QD-1025's race: a cache drop waits for the round running on a ref it drops and runs nothing of itself before that
// round ends, so the round neither reads a half-dropped cache nor stores, after the drop, files and a manifest that the
// reset forgets while the cache keeps them, which the next round would then count as held.

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// The round holds inside its fetch until the drop finds it running and waits at search.sync.drop.waiting, which checks
// that nothing of the drop ran yet and lets the round go on; at the round's last barrier the drop has not returned.
// After both, the cache holds nothing of the ref, and the next round fetches every file again and a search finds both
// documents.
func TestADropWaitsForTheRunningRound(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/harbor.md", "Harbor lights\nthe evening boat"))
	synced := world.sync
	repoId, refId := synced.repoId, synced.refId
	synced.head.push(t, evsTestId("writer"), testEngineDocument(t, "doc", 2, 1, "notes/quay.md", "Quay\nthe harbor wall"))
	inFetch := make(chan struct{})
	release := make(chan struct{})
	synced.source.beforeFetch[synced.source.fetchCalls] = func() {
		close(inFetch)
		<-release
	}
	key := searchSyncBarrierKey(repoId, refId)
	waited := make(chan struct{})
	dropReturned := make(chan struct{})
	SetTestHooks(&TestHooks{Barrier: func(name string, barrierKey string) {
		if barrierKey != key {
			return
		}
		switch name {
		case "search.sync.drop.waiting":
			// the drop found the round running and did nothing yet: the cache still holds what the last round kept
			if held, err := synced.cache.cache.Ref(repoId, refId); err != nil || held == nil || len(held.Files) == 0 {
				t.Errorf("the drop began before the round it waits for ended: %+v, %v", held, err)
			}
			close(waited)
			close(release)
		case "search.sync.retired":
			select {
			case <-dropReturned:
				t.Error("the drop returned while a round ran on a ref it drops")
			default:
			}
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	roundErr := make(chan error, 1)
	go func() {
		roundErr <- synced.sync.RunRound(context.Background(), repoId, refId, false)
	}()
	<-inFetch
	dropErr := make(chan error, 1)
	go func() {
		err := world.engine.DropCache(nil)
		close(dropReturned)
		dropErr <- err
	}()
	if err := <-roundErr; err != nil {
		t.Fatal(err)
	}
	if err := <-dropErr; err != nil {
		t.Fatal(err)
	}
	SetTestHooks(nil)
	select {
	case <-waited:
	default:
		t.Fatal("the drop never waited for the round")
	}
	if held, err := synced.cache.cache.Ref(repoId, refId); err != nil || held != nil {
		t.Fatalf("the drop left what the round stored: %+v, %v", held, err)
	}
	fetched := len(synced.source.fetched())
	synced.round(t)
	if len(synced.source.fetched()) == fetched {
		t.Fatal("the round after the drop fetched nothing")
	}
	if hits, _ := world.all(t, &SearchRequest{Text: "harbor"}); !slices.Equal(testHitPaths(hits), []string{"notes/harbor.md", "notes/quay.md"}) {
		t.Fatalf("after the drop and a round, hits %v", testHitPaths(hits))
	}
}

// §5.9's delete row where a round still runs on a ref the scope let go, as a search that read the newer log leaves it: the
// lost read's drop waits for that round, so what it stored goes too, and a round that waited behind the drop stores
// nothing after it.
func TestALostReadWaitsForTheRoundOfARefNoLongerFollowed(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/harbor.md", "Harbor lights\nthe evening boat"))
	synced := world.sync
	cache, repoId, refId := synced.cache.cache, synced.repoId, synced.refId
	synced.head.push(t, evsTestId("writer"), testEngineDocument(t, "doc", 2, 1, "notes/quay.md", "Quay\nthe harbor wall"))
	inFetch := make(chan struct{})
	release := make(chan struct{})
	synced.source.beforeFetch[synced.source.fetchCalls] = func() {
		close(inFetch)
		<-release
	}
	waited := make(chan struct{})
	SetTestHooks(&TestHooks{Barrier: func(name string, barrierKey string) {
		if name == "search.sync.drop.waiting" && barrierKey == searchSyncBarrierKey(repoId, refId) {
			close(waited)
			close(release)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	synced.sync.stateLock.Lock()
	ref := synced.sync.refs[[2]Id{repoId, refId}]
	synced.sync.stateLock.Unlock()
	roundErr := make(chan error, 1)
	go func() {
		roundErr <- synced.sync.RunRound(context.Background(), repoId, refId, false)
	}()
	<-inFetch
	synced.sync.Unfollow(repoId, refId)
	err := synced.sync.dropAndReset(&repoId, func() error { return cache.ApplyLostRead(t.Context(), repoId, nil) })
	if err != nil {
		t.Fatal(err)
	}
	if err := <-roundErr; err != nil {
		t.Fatal(err)
	}
	SetTestHooks(nil)
	select {
	case <-waited:
	default:
		t.Fatal("the drop never waited for the round")
	}
	if err := synced.sync.round(t.Context(), ref, false); !errors.Is(err, ErrSearchSyncUnfollowed) {
		t.Fatalf("a round of the ref after the drop: %v", err)
	}
	if held, err := cache.Ref(repoId, refId); err != nil || held != nil {
		t.Fatalf("the lost repo is still held: %+v, %v", held, err)
	}
	if repoIds, err := cache.RepoIds(); err != nil || len(repoIds) != 0 {
		t.Fatalf("files of the lost repo stay: %v, %v", repoIds, err)
	}
	synced.sync.stateLock.Lock()
	leaving := len(synced.sync.leaving)
	synced.sync.stateLock.Unlock()
	if leaving != 0 {
		t.Fatalf("%d refs are still kept as leaving", leaving)
	}
}

// An ERASE that comes while a round fetches the file whose key it destroys: the hint's first pass finds nothing of it,
// and the pass after the round takes what the round kept, so neither the cache nor the manifest holds it.
func TestAnEraseTakesWhatTheRunningRoundStillKept(t *testing.T) {
	world := newTestSyncWorld(t, false)
	world.source.slotKeyed = true
	world.push(t, evsTestId("writer"), "first", 2)
	world.round(t)
	cache := world.cache.cache
	before := testSnapshotPaths(world.snapshot(t))
	world.push(t, evsTestId("second writer"), "second", 2)
	fetching := ""
	for path := range world.listingAt(t, 0) {
		if parsed, ok := indexParsePath(path, false); ok && parsed.kind == indexPathSlot && !slices.Contains(before, path) {
			fetching = path
		}
	}
	if fetching == "" {
		t.Fatal("the second push wrote no file of its own")
	}
	inFetch, release := make(chan struct{}), make(chan struct{})
	world.source.beforeFetch[world.source.fetchCalls] = func() {
		close(inFetch)
		<-release
	}
	waited := make(chan struct{})
	SetTestHooks(&TestHooks{Barrier: func(name string, barrierKey string) {
		if name == "search.sync.drop.waiting" && barrierKey == searchSyncBarrierKey(world.repoId, world.refId) {
			close(waited)
			close(release)
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	roundErr := make(chan error, 1)
	go func() {
		roundErr <- world.sync.RunRound(context.Background(), world.repoId, world.refId, false)
	}()
	<-inFetch
	if err := world.sync.applyErases(t.Context(), world.repoId, []*SearchErase{world.eraseHint(fetching)}, evsCacheErased{Version: 1}); err != nil {
		t.Fatal(err)
	}
	if err := <-roundErr; err != nil {
		t.Fatal(err)
	}
	SetTestHooks(nil)
	select {
	case <-waited:
	default:
		t.Fatal("the hint never waited for the round")
	}
	held, err := cache.Ref(world.repoId, world.refId)
	if err != nil || held == nil {
		t.Fatalf("held %+v, %v", held, err)
	}
	if slices.ContainsFunc(held.Files, func(file SearchCacheFile) bool { return file.Key.Path == fetching }) {
		t.Fatal("the round's copy of the erased file stayed")
	}
	if paths := testSnapshotPaths(world.snapshot(t)); slices.Contains(paths, fetching) || len(paths) < len(before) {
		t.Fatalf("a search goes over %v", paths)
	}
}
