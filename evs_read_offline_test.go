//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Reads away from the store's holder (evs_read_offline.go; §11.11's offline row, D-EVS-76, D-SDK-37, D-MCP-36; FS-130's
// cache cases, FI-32's read clause): a Community device whose network store another device holds reads what it read
// before from its cache while the holder is away, inline, segment- and slot-keyed alike, as verified when fetched and
// as of its pins; a caller that will not wait gets EVS_HOLDER_OFFLINE naming the holder for what it lacks, and any
// other waits, shown "on <holder>, offline", until the holder answers; and on a hosted store nothing is cached.
// The holder is storage_current_remote_test.go's stand-in. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"testing"
	"time"
)

// A read of path through test's client, its content and info.
func evsReadOfflineTestRead(ctx context.Context, test *evsTestClient, repoId Id, args *EvsReadArgs) ([]byte, *EvsFileInfo, error) {
	out := &bytes.Buffer{}
	info, err := test.client.Repo(repoId).ReadHead(ctx, args, out)
	return out.Bytes(), info, err
}

type evsReadOfflineTestWriter func([]byte) (int, error)

func (self evsReadOfflineTestWriter) Write(p []byte) (int, error) {
	return self(p)
}

// err is EVS_HOLDER_OFFLINE naming holder.
func evsReadOfflineTestRequireOffline(t *testing.T, what string, err error, holder *storageCurrentRemoteTestHolder) {
	t.Helper()
	offline, ok := EvsHolderOfflineOf(err)
	if !ok || !errors.Is(err, ErrEvsHolderOffline) || offline.Code() != EvsHolderOfflineCode {
		t.Fatalf("%s: %v", what, err)
	}
	if offline.HolderId != holder.holderId || offline.Holder != "desk" {
		t.Fatalf("%s: the holder %s %q", what, offline.HolderId, offline.Holder)
	}
}

// FS-130: reads served from the cache with the holder away, an inline file, one in a segment and one keyed in a slot
// of its own, each the version this device read, named as the cache's with the holder and when it was fetched, and a
// caller that will not wait served from it alike; what the cache lacks, and a read that asks for the holder's head,
// answer EVS_HOLDER_OFFLINE at once to a caller that will not wait. Nothing reaches the holder while it is away.
func TestEvsReadOfflineServesTheCacheWhileTheHolderIsAway(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "docs/a.txt", content: []byte("first")})
	large := evsTestContent("large", 300*1024)
	world.push(&evsTestChange{path: "docs/large.bin", content: large, segment: true})
	slotId := evsTestId("a slot of its own")
	world.push(&evsTestChange{path: "docs/keyed.txt", content: []byte("keyed in a slot"), segment: true, slotId: &slotId})
	version := world.push(&evsTestChange{path: "docs/a.txt", content: []byte("second")})
	world.push(&evsTestChange{path: "docs/unread.txt", content: []byte("never read")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	want := map[string][]byte{"docs/a.txt": []byte("second"), "docs/large.bin": large, "docs/keyed.txt": []byte("keyed in a slot")}
	online := map[string]*EvsFileInfo{}
	for path, content := range want {
		read, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: path})
		if err != nil || !bytes.Equal(read, content) || info.Offline != nil {
			t.Fatalf("%s online: %d bytes, %+v, %v", path, len(read), info, err)
		}
		online[path] = info
	}
	usage, err := reader.client.CacheUsage()
	if err != nil || !usage.Active || usage.FileCount < 3 || usage.ByteCount < int64(len(large)) {
		t.Fatalf("the cache after the reads %+v, %v", usage, err)
	}
	// the cache's names show no path (I-13)
	store, err := reader.client.mirrorCache().repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	files, err := store.List("")
	if err != nil || len(files) == 0 {
		t.Fatalf("the cache's files %v, %v", files, err)
	}
	for _, file := range files {
		if bytes.Contains([]byte(file.Name), []byte("docs")) || bytes.Contains([]byte(file.Name), []byte(".txt")) {
			t.Fatalf("a cache file named %q", file.Name)
		}
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	routes, _, _ := holder.seen()
	for path, content := range want {
		for _, noWait := range []bool{true, false} {
			read, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: path, NoWait: noWait})
			if err != nil || !bytes.Equal(read, content) {
				t.Fatalf("%s away, no wait %v: %d bytes, %v", path, noWait, len(read), err)
			}
			held := online[path]
			if info.Version != held.Version || info.CommitVersion != held.CommitVersion || info.HeadVersion != held.HeadVersion ||
				info.PushId != held.PushId || info.SignerSidecarId != world.signer.sidecarId || info.GitOid != held.GitOid ||
				info.Size != uint64(len(content)) || info.Path != path {
				t.Fatalf("%s away: %+v, online %+v", path, info, held)
			}
			if info.Offline == nil || info.Offline.HolderId != holder.holderId || info.Offline.Holder != "desk" ||
				!info.Offline.CachedAt.Equal(reader.clock.Now()) || info.Offline.Since.IsZero() {
				t.Fatalf("%s away: offline %+v", path, info.Offline)
			}
		}
	}
	if read, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/a.txt"}); err != nil || info.Version != 2 || info.CommitVersion != version || string(read) != "second" {
		t.Fatalf("a.txt away: %q %+v %v", read, info, err)
	}
	// what the cache lacks, and the holder's head, answer at once to a caller that will not wait
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/unread.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a path never read", err, holder)
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/a.txt", NoWait: true, Fresh: true})
	evsReadOfflineTestRequireOffline(t, "a fresh read", err, holder)
	// past the read's bound by its sealed size, as online
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "docs/large.bin", NoWait: true, MaxByteCount: 1024}); !errors.Is(err, ErrEvsReadTooLarge) {
		t.Fatalf("a bounded read away: %v", err)
	}
	if after, _, _ := holder.seen(); len(after) != len(routes) {
		t.Fatalf("the holder was asked %d times while away", len(after)-len(routes))
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
		t.Fatalf("alarms %+v", alarms)
	}
}

// FS-130: a read of content the cache lacks waits for the holder, counted waiting with the holder's name beside a
// storage status that shows it unreachable ("on desk, offline"); it asks again at its retry interval, and the
// person's retry, which brings the link back, wakes it at once, the read then answered by the holder. A read whose ctx
// ends while it waits answers ctx's error.
func TestEvsReadOfflineWaitsForTheHolderShowingItOffline(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("read before")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("never read")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	states := storageCurrentRemoteTestStates(device)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil {
		t.Fatal(err)
	}
	storageCurrentRemoteTestAwaitReachable(t, states, true)
	loopClock := &evsSubscribeLoopClock{evsTestClock: reader.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	reader.client.clock = loopClock

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	type answer struct {
		content []byte
		info    *EvsFileInfo
		err     error
	}
	answers := make(chan answer, 1)
	go func() {
		content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt"})
		answers <- answer{content: content, info: info, err: err}
	}()
	// it waits: its retry timer armed, and no answer
	if wait := testSocketAwait(t, loopClock.armed, "the read's wait"); wait != reader.client.settings.OfflineReadRetryInterval {
		t.Fatalf("the read waits %s", wait)
	}
	select {
	case got := <-answers:
		t.Fatalf("a read answered while the holder is away: %v", got.err)
	default:
	}
	// shown "on desk, offline": the read waiting for desk, and the status's holder unreachable
	waiting, count := reader.client.OfflineWaits()
	if count != 1 || waiting == nil || waiting.HolderId != holder.holderId || waiting.Holder != "desk" {
		t.Fatalf("the waits %d %+v", count, waiting)
	}
	if state := storageCurrentRemoteTestAwaitReachable(t, states, false); state.Holder != "desk" || state.HolderId == nil || *state.HolderId != holder.holderId {
		t.Fatalf("the status while away %+v", state)
	}
	// the interval passes with the holder still away: asked again, and waiting again
	dials := holder.dialCount()
	loopClock.fire <- loopClock.Now()
	if wait := testSocketAwait(t, loopClock.armed, "the read's second wait"); wait != reader.client.settings.OfflineReadRetryInterval {
		t.Fatalf("the read waits %s", wait)
	}
	select {
	case got := <-answers:
		t.Fatalf("a read answered while the holder is still away: %v", got.err)
	default:
	}
	// the link answers at once while offline: asking again dials nothing
	if after := holder.dialCount(); after != 0 {
		t.Fatalf("%d dials (%d before) of a holder the link holds offline", after, dials)
	}
	// the person's retry finds the holder: the link's change wakes the read, which the holder answers
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	got := testSocketAwait(t, answers, "the read's answer")
	if got.err != nil || string(got.content) != "never read" || got.info.Offline != nil {
		t.Fatalf("the read once the holder answered: %q %+v %v", got.content, got.info, got.err)
	}
	if waiting, count := reader.client.OfflineWaits(); count != 0 || waiting != nil {
		t.Fatalf("waits after the answer %d %+v", count, waiting)
	}
	// now cached: away again, it reads from the cache
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt"}); err != nil || string(content) != "never read" || info.Offline == nil {
		t.Fatalf("b.txt away once read: %q %+v %v", content, info, err)
	}
	// a read whose ctx ends while it waits
	world.push(&evsTestChange{path: "c.txt", content: []byte("later")})
	cancelled, cancel := context.WithCancel(ctx)
	go func() {
		content, info, err := evsReadOfflineTestRead(cancelled, reader, world.repoId, &EvsReadArgs{Path: "c.txt"})
		answers <- answer{content: content, info: info, err: err}
	}()
	testSocketAwait(t, loopClock.armed, "the cancelled read's wait")
	cancel()
	if got := testSocketAwait(t, answers, "the cancelled read's answer"); !errors.Is(got.err, context.Canceled) {
		t.Fatalf("a read whose ctx ended: %v", got.err)
	}
	if _, count := reader.client.OfflineWaits(); count != 0 {
		t.Fatalf("%d waits after the cancel", count)
	}
}

// FI-32's read clause: the cache serves no version below its reader's read record. A path whose newest read version
// the cache no longer holds is not read from an older one the cache does hold: a caller that will not wait gets
// EVS_HOLDER_OFFLINE, while the older version asked for by number reads. A version read before an ERASE this device
// has since learned of, its erasure ref's pin moved, is not read from the cache.
func TestEvsReadOfflineServesNoVersionBelowTheRecordOrPastAnErasure(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("one")})
	world.push(&evsTestChange{path: "b.txt", content: []byte("bee")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	for _, path := range []string{"a.txt", "b.txt"} {
		if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: path}); err != nil {
			t.Fatal(err)
		}
	}
	world.push(&evsTestChange{path: "a.txt", content: []byte("two")})
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil || string(content) != "two" || info.Version != 2 {
		t.Fatalf("a.txt's second version: %q %+v %v", content, info, err)
	}
	record, ok, err := reader.client.pins.ReadRecord(world.repoId, world.refId, "a.txt")
	if err != nil || !ok || record.EntryVersion != 2 {
		t.Fatalf("a.txt's record %+v %v %v", record, ok, err)
	}
	// the record's version gone from the cache, as a kill or a lost file leaves it; the first version still held
	cache := reader.client.mirrorCache()
	func() {
		cache.lock.Lock()
		defer cache.lock.Unlock()
		pathKey := cache.pathKeyOf(world.repoId, world.refId, "a.txt")
		if err := cache.removeWithLock(world.repoId, cache.versionName(pathKey, 2), cache.pathPage(pathKey)); err != nil {
			t.Fatal(err)
		}
		held, _, err := cache.versionWithLock(world.repoId, world.refId, "a.txt", 1)
		if err != nil || held == nil {
			t.Fatalf("the first version is gone: %v", err)
		}
	}()

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a path whose record's version the cache lacks", err, holder)
	// by number, the older version reads
	content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", Version: 1, NoWait: true})
	if err != nil || string(content) != "one" || info.Version != 1 || info.Offline == nil {
		t.Fatalf("a.txt's first version by number: %q %+v %v", content, info, err)
	}
	// b.txt reads until this device learns of an ERASE: then the holder must say what it still holds
	if content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt", NoWait: true}); err != nil || string(content) != "bee" {
		t.Fatalf("b.txt before the erasure pin moved: %q %v", content, err)
	}
	erasure := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	if err := reader.client.pins.Raise(erasure); err != nil {
		t.Fatal(err)
	}
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "b.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a version read before an erasure this device learned of", err, holder)
}

// Learning an erasure after reconstruction cannot stamp the read with the newer pin.
func TestEvsReadOfflineKeepsTheErasurePinFromBeforeTheRead(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("previously verified")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	pin := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	var out bytes.Buffer
	writer := evsReadOfflineTestWriter(func(p []byte) (int, error) {
		if err := reader.client.pins.Raise(pin); err != nil {
			return 0, err
		}
		return out.Write(p)
	})
	if _, err := reader.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, writer); err != nil {
		t.Fatal(err)
	}
	if out.String() != "previously verified" {
		t.Fatalf("online read returned %q", out.String())
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "an erasure learned before the read finished", err, holder)
	if len(content) != 0 {
		t.Fatalf("offline read returned %d bytes", len(content))
	}
	runtime.KeepAlive(device)
}

// A read that finishes after the selected holder changes cannot warm the replacement's cache.
func TestEvsReadOfflineDoesNotCacheAReadAcrossAStoreSwap(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("from the first store")})
	first := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, first, nil)
	reader := world.reader(t, evsTestId("reader"))
	storageCurrentRemoteTestUse(t, reader, device)
	second := newStorageCurrentRemoteTestHolder(t, world)
	second.holderId = evsTestId("another store indexer")
	second.genesis = storageCurrentTestGenesis("another network store")
	replacementDevice := newStorageCurrentRemoteTestDevice(t, second, nil)
	replacement := replacementDevice.CurrentStore()
	if err := replacement.Err(); err != nil {
		t.Fatal(err)
	}
	second.goAway()

	writer := evsReadOfflineTestWriter(func(p []byte) (int, error) {
		if err := reader.client.SetStoreEndpoint(replacement.Evs()); err != nil {
			return 0, err
		}
		return len(p), nil
	})
	ctx := t.Context()
	if _, err := reader.client.Repo(world.repoId).ReadHead(ctx, &EvsReadArgs{Path: "a.txt"}, writer); err != nil {
		t.Fatal(err)
	}
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a read that finished across a store swap", err, second)
	if len(content) != 0 {
		t.Fatalf("the replacement store's offline read returned %d bytes", len(content))
	}
	runtime.KeepAlive(device)
	runtime.KeepAlive(replacementDevice)
}

// A holder can serve a different store after a move. The same holder ID alone does not identify cached reads.
func TestEvsReadOfflineDoesNotServeCacheFromAnotherGenesis(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("from the first store")})
	first := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, first, nil)
	reader := world.reader(t, evsTestId("reader"))
	original := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}

	second := newStorageCurrentRemoteTestHolder(t, world)
	second.genesis = storageCurrentTestGenesis("another network store")
	replacement := newStorageCurrentRemoteTestDevice(t, second, nil)
	second.goAway()
	storageCurrentRemoteTestUse(t, reader, replacement)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	evsReadOfflineTestRequireOffline(t, "a cache entry from the previous Genesis", err, second)
	if len(content) != 0 {
		t.Fatalf("new store's offline read returned %d bytes", len(content))
	}

	first.goAway()
	storageCurrentRemoteTestCloseIdle(original)
	storageCurrentRemoteTestUse(t, reader, device)
	content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil || info.Offline == nil || string(content) != "from the first store" {
		t.Fatalf("original store's offline read: %q %+v %v", content, info, err)
	}
	runtime.KeepAlive(device)
	runtime.KeepAlive(replacement)
}

// An older cache record without store provenance stays on disk and becomes usable after a verified refresh.
func TestEvsReadOfflineRefreshesACacheEntryWithoutStoreProvenance(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("cached content")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	_, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil {
		t.Fatal(err)
	}
	cache := reader.client.mirrorCache()
	store, err := cache.repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	pathKey := cache.pathKeyOf(world.repoId, world.refId, args.Path)
	name := cache.versionName(pathKey, info.Version)
	record, err := evsCacheReadJson[map[string]json.RawMessage](store, name)
	if err != nil || record == nil {
		t.Fatalf("original cache record: %v", err)
	}
	delete(*record, "store")
	if err := evsCacheWriteJson(store, name, *record); err != nil {
		t.Fatal(err)
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	evsReadOfflineTestRequireOffline(t, "a cached read with no recorded store", err, holder)
	if exists, err := cache.fileExists(world.repoId, name); err != nil || !exists {
		t.Fatalf("old cached record removed after the miss: %v", err)
	}

	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil || info.Offline == nil || string(content) != "cached content" {
		t.Fatalf("refreshed cached read: %q %+v %v", content, info, err)
	}
	runtime.KeepAlive(device)
}

// A discarded version stays unavailable after the reseeded ref grows past its former head.
func TestEvsReadOfflineRejectsACachedVersionAfterReseedAndRegrowth(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("retained")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}
	pins := reader.client.pins
	retained, ok, err := pins.Pin(world.repoId, world.refId)
	if err != nil || !ok {
		t.Fatalf("retained pin: %v, %v", ok, err)
	}
	world.push(&evsTestChange{path: "a.txt", content: []byte("discarded")})
	_, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	if err != nil {
		t.Fatal(err)
	}
	incidentId := evsTestId("reseed incident")
	if err := pins.lowerByReseed(retained, incidentId.Bytes(), reader.clock.Now(), 1); err != nil {
		t.Fatal(err)
	}
	regrown := &EvsPin{RepoId: world.repoId, RefId: world.refId, Version: info.HeadVersion + 1, Chain: [32]byte{2}}
	if err := pins.Raise(regrown); err != nil {
		t.Fatal(err)
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{
		Path: args.Path, Version: info.Version, NoWait: true,
	})
	evsReadOfflineTestRequireOffline(t, "an explicit version lost in the reseed", err, holder)
	if len(content) != 0 {
		t.Fatalf("offline read returned the discarded version: %d bytes", len(content))
	}
	runtime.KeepAlive(device)
}

// The device can learn an erasure while reconstructing from sealed cache objects.
func TestEvsReadOfflineRechecksThePinBeforeReturningCachedBytes(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("previously verified")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	args := &EvsReadArgs{Path: "a.txt", NoWait: true}
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args); err != nil {
		t.Fatal(err)
	}
	pin := &EvsPin{RepoId: world.repoId, RefId: EvsErasureRefId(world.repoId), Version: 1, Chain: [32]byte{1}}
	reconstructing := false
	reader.client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error {
		reconstructing = true
		return reader.client.pins.Raise(pin)
	})
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, args)
	evsReadOfflineTestRequireOffline(t, "an erasure learned during reconstruction", err, holder)
	if !reconstructing || len(content) != 0 {
		t.Fatalf("reconstructing %v, offline read returned %d bytes", reconstructing, len(content))
	}
	runtime.KeepAlive(device)
}

// Written segments stay cached: a version this device wrote and read back reads away from the holder from the
// segment it uploaded, held whole, with no range of it copied again.
func TestEvsReadOfflineServesAWrittenSegmentWhole(t *testing.T) {
	writer := newEvsTestWriter(t)
	holder := newStorageCurrentRemoteTestHolder(t, writer.server)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	handle := storageCurrentRemoteTestUse(t, writer.test, device)
	large := evsTestEdited("large", 256*1024)
	if _, err := writer.write(t, "docs/large.bin", large); err != nil {
		t.Fatal(err)
	}
	store, err := writer.test.client.mirrorCache().repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	segments, err := store.List(evsCacheSegmentDirectory)
	if err != nil || len(segments) == 0 {
		t.Fatalf("the written segments cached %v, %v", segments, err)
	}
	usage, err := writer.test.client.CacheUsage()
	if err != nil || usage.PinnedByteCount != 0 || usage.FileCount != len(segments) {
		t.Fatalf("written segments are clean: %+v %v", usage, err)
	}
	ctx := t.Context()
	content, _, err := evsReadOfflineTestRead(ctx, writer.test, writer.world.repoId, &EvsReadArgs{Path: "docs/large.bin"})
	if err != nil || !bytes.Equal(content, large) {
		t.Fatalf("read back: %d bytes, %v", len(content), err)
	}
	if ranges, err := store.List(evsCacheRangeDirectory); err != nil || len(ranges) != 0 {
		t.Fatalf("a range of a segment held whole was copied: %v %v", ranges, err)
	}
	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	content, info, err := evsReadOfflineTestRead(ctx, writer.test, writer.world.repoId, &EvsReadArgs{Path: "docs/large.bin", NoWait: true})
	if err != nil || !bytes.Equal(content, large) || info.Offline == nil {
		t.Fatalf("away: %d bytes, %+v, %v", len(content), info, err)
	}
}

// An inline record is content the cache evicts as any, cut from its version's entry, whose statement and entry the read
// record pins: past the cap the record goes and its version stays, and the read, the cache lacking the record, answers
// EVS_HOLDER_OFFLINE to a caller that will not wait; read again from the holder, the version is cached whole again.
func TestEvsReadOfflineEvictsAnInlineRecordAndKeepsItsStatement(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("inline content")})
	holder := newStorageCurrentRemoteTestHolder(t, world)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	ctx := t.Context()
	if _, _, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil {
		t.Fatal(err)
	}
	store, err := reader.client.mirrorCache().repoStore(world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	files := func(directory string) []SidecarStoreEntry {
		t.Helper()
		listed, err := store.List(directory)
		if err != nil {
			t.Fatal(err)
		}
		return listed
	}
	read := func(name string) []byte {
		t.Helper()
		reader, err := store.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	inline, versions := files(evsCacheInlineDirectory), files(evsCacheVersionDirectory)
	if len(inline) != 1 || len(versions) != 1 {
		t.Fatalf("the cache holds inline records %v and versions %v", inline, versions)
	}
	// the version's stored entry holds no inline body, and says where it lay
	body := read(inline[0].Name)
	record := &evsCachedVersionRecord{}
	if err := json.Unmarshal(read(versions[0].Name), record); err != nil {
		t.Fatal(err)
	}
	if len(record.Inline) != 1 || record.Inline[0].Name != inline[0].Name || record.Inline[0].Length != len(body) ||
		bytes.Contains(record.Entry, body) {
		t.Fatalf("the stored version %+v", record.Inline)
	}

	holder.goAway()
	storageCurrentRemoteTestCloseIdle(handle)
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true}); err != nil || string(content) != "inline content" || info.Offline == nil {
		t.Fatalf("away: %q %+v %v", content, info, err)
	}
	// the smallest cap: the inline record goes, the version's statement and entry stay
	if err := reader.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if inline, versions := files(evsCacheInlineDirectory), files(evsCacheVersionDirectory); len(inline) != 0 || len(versions) != 1 {
		t.Fatalf("past the cap: inline records %v, versions %v", inline, versions)
	}
	usage, err := reader.client.CacheUsage()
	if err != nil || usage.FileCount != 1 || usage.PinnedByteCount != usage.ByteCount {
		t.Fatalf("past the cap %+v, %v", usage, err)
	}
	_, _, err = evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt", NoWait: true})
	evsReadOfflineTestRequireOffline(t, "a version whose inline record was evicted", err, holder)
	// the holder back: read from it, and cached whole again
	if err := reader.client.SetCacheCap(0); err != nil {
		t.Fatal(err)
	}
	holder.comeBack()
	if err := device.RetryStoreHolder(ctx); err != nil {
		t.Fatal(err)
	}
	if content, info, err := evsReadOfflineTestRead(ctx, reader, world.repoId, &EvsReadArgs{Path: "a.txt"}); err != nil || string(content) != "inline content" || info.Offline != nil {
		t.Fatalf("from the holder again: %q %+v %v", content, info, err)
	}
	if inline := files(evsCacheInlineDirectory); len(inline) != 1 {
		t.Fatalf("read again, inline records %v", inline)
	}
}

// Pro and Team unchanged: a client of the hosted store caches nothing and reads nothing from a cache.
func TestEvsReadOfflineLeavesTheHostedStoreAlone(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("hosted"), segment: true})
	reader := world.reader(t, evsTestId("reader"))
	content, info, err := evsReadOfflineTestRead(t.Context(), reader, world.repoId, &EvsReadArgs{Path: "a.txt"})
	if err != nil || string(content) != "hosted" || info.Offline != nil {
		t.Fatalf("a hosted read: %q %+v %v", content, info, err)
	}
	usage, err := reader.client.CacheUsage()
	if err != nil || usage.Active || usage.FileCount != 0 || usage.ByteCount != 0 {
		t.Fatalf("a hosted client's cache %+v %v", usage, err)
	}
	if _, ok := reader.client.cacheHolder(); ok {
		t.Fatal("a hosted client caches")
	}
	// a mirror sync's look in the cache, a cap and the person's questions make nothing on the hosted store
	if err := reader.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if moved, err := reader.client.cacheMoveSegment(world.repoId, bytes.Repeat([]byte{1}, 32), func(io.Reader) error {
		return errors.New("nothing to move")
	}); moved || err != nil {
		t.Fatalf("a hosted sync's move: %v %v", moved, err)
	}
	if kept, err := reader.client.CacheKeptOffline(world.repoId); kept || err != nil {
		t.Fatalf("kept offline on the hosted store: %v %v", kept, err)
	}
	if err := reader.client.cacheDeliveredSegment(world.repoId, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if usage, err := reader.client.CacheUsage(); err != nil || usage.CapByteCount != 1 || usage.FileCount != 0 {
		t.Fatalf("a hosted client's cache %+v %v", usage, err)
	}
	mirrors, err := reader.client.args.Store.Directory(evsMirrorDirectory, "")
	if err != nil {
		t.Fatal(err)
	}
	if files, err := mirrors.List(""); err != nil || len(files) != 0 {
		t.Fatalf("the hosted store's mirror directory holds %v, %v", files, err)
	}
}
