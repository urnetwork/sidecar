//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The cache's index and eviction (evs_mirror_cache.go; §11.11's cache and evict rows, D-EVS-76, D-CORE-24, FI-32's
// eviction clause): a sealed, paged index of size, coarse last access and pins; least recently used clean content
// out first past the cap; nothing pinned, no queued write and nothing a full sync holds ever evicted; cache-only
// objects counting for no mirror family; written segments staying cached; and only a client whose store another
// device holds caching at all. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// A client of its own store whose cache's access buckets are a minute each, on a few pages, so a test's eviction
// order is its clock's.
func evsMirrorCacheTestClient(t *testing.T) *evsTestClient {
	t.Helper()
	test := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t))
	test.client.settings.CacheAccessGranularity = time.Minute
	test.client.settings.CachePageCount = 4
	return test
}

// A segment of byteCount bytes from label, and its id.
func evsMirrorCacheTestSegment(label string, byteCount int) ([]byte, []byte) {
	content := evsTestContent(label, byteCount)
	id := sha256.Sum256(append([]byte(label), content...))
	content = append([]byte(label), content...)
	return id[:], content
}

// Keeps a whole segment in the client's cache at the clock's now.
func evsMirrorCacheTestPut(t *testing.T, test *evsTestClient, repoId Id, segmentId []byte, content []byte, pins EvsCachePin) {
	t.Helper()
	if err := test.client.cacheSegment(repoId, segmentId, bytes.NewReader(content), int64(len(content)), pins); err != nil {
		t.Fatal(err)
	}
}

// Whether the cache's index holds a segment, and whether its file is there.
func evsMirrorCacheTestHeld(t *testing.T, test *evsTestClient, repoId Id, segmentId []byte) (bool, bool) {
	t.Helper()
	cache := test.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	name := evsCacheSegmentName(segmentId)
	made, err := cache.loadIfMadeWithLock()
	if err != nil {
		t.Fatal(err)
	}
	indexed := false
	if made {
		if indexed, err = cache.heldWithLock(repoId, name); err != nil {
			t.Fatal(err)
		}
	}
	store, err := cache.repoStore(repoId)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Open(name)
	if err == nil {
		reader.Close()
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatal(err)
	}
	return indexed, err == nil
}

// The client's usage.
func evsMirrorCacheTestUsage(t *testing.T, test *evsTestClient) *EvsCacheUsage {
	t.Helper()
	usage, err := test.client.CacheUsage()
	if err != nil {
		t.Fatal(err)
	}
	return usage
}

// An index entry of byteCount bytes, its file a few bytes long, at the clock's now, then the eviction a put makes: the
// index alone decides eviction, so a test reaches 2 GiB with no 2 GiB on disk.
func evsMirrorCacheTestEntry(t *testing.T, test *evsTestClient, repoId Id, kind evsCacheKind, name string, byteCount int64, pins EvsCachePin) {
	t.Helper()
	cache := test.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if err := cache.loadWithLock(); err != nil {
		t.Fatal(err)
	}
	entry := &evsCacheEntry{kind: kind, name: name, byteCount: byteCount, pins: pins}
	if err := cache.putWithLock(repoId, entry, test.client.clock.Now(), func(writer io.Writer) error {
		_, err := writer.Write([]byte("stand-in"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.evictWithLock(); err != nil {
		t.Fatal(err)
	}
}

func TestEvsMirrorCachePagesRoundTripAndRefuseWhatTheyDoNotGive(t *testing.T) {
	entries := []*evsCacheEntry{
		{kind: evsCacheSegment, repoId: evsTestId("repo"), name: evsCacheSegmentName(bytes.Repeat([]byte{1}, 32)), byteCount: 8 << 20, accessed: 1_800_000_000, pins: EvsCachePinQueued},
		{kind: evsCacheRange, repoId: evsTestId("repo"), name: evsCacheRangeName(bytes.Repeat([]byte{2}, 32), 104, 4096), byteCount: 4096, accessed: -5},
		{kind: evsCacheSlot, repoId: evsTestId("other"), name: evsCacheSlotName(bytes.Repeat([]byte{3}, 16)), byteCount: 600, pins: EvsCachePinControl | EvsCachePinOffline},
		{kind: evsCacheVersion, repoId: evsTestId("repo"), name: "ver/00", byteCount: 2000, pins: EvsCachePinRecord, pathKey: [16]byte{9, 8, 7}, version: 1 << 40},
		{kind: evsCacheInline, repoId: evsTestId("repo"), name: evsCacheInlineName([]byte("a sealed inline record")), byteCount: 22, accessed: 1_800_003_600, pins: EvsCachePinSearch},
	}
	data := encodeEvsCachePage(entries)
	decoded, err := decodeEvsCachePage(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != len(entries) {
		t.Fatalf("%d entries back of %d", len(decoded), len(entries))
	}
	for i, entry := range entries {
		if *decoded[i] != *entry {
			t.Fatalf("entry %d: %+v, want %+v", i, decoded[i], entry)
		}
	}
	// a range name gives its offset and length back, and no other name does
	if offset, length, ok := parseEvsCacheRangeName(entries[1].name); !ok || offset != 104 || length != 4096 {
		t.Fatalf("the range name %q: %d %d %v", entries[1].name, offset, length, ok)
	}
	for _, name := range []string{"rng/ab/104-4096", "rng/ab/0000000104", "rng/ab/0000000104-0000000000", "seg/ab"} {
		if _, _, ok := parseEvsCacheRangeName(name); ok {
			t.Fatalf("%q parsed as a range", name)
		}
	}
	unknownKind := bytes.Clone(data)
	unknownKind[len(evsCachePageMagic)+1] = 9
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"another magic": append([]byte("urc0"), data[4:]...),
		"cut short":     data[:len(data)-3],
		"trailing":      append(bytes.Clone(data), 0),
		"a count past":  append([]byte(evsCachePageMagic), 0xff, 0xff, 0xff, 0x0f),
		"unknown kind":  unknownKind,
	} {
		if _, err := decodeEvsCachePage(bad); !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// an empty page is no entries
	if decoded, err := decodeEvsCachePage(encodeEvsCachePage(nil)); err != nil || len(decoded) != 0 {
		t.Fatalf("an empty page: %v %v", decoded, err)
	}
}

// The device's git stores count against the cap once, as what is pinned does: the least recently used file goes as they
// grow, and nothing goes where there is no cap (DESIGN-COMPUTE §52.2's cap row).
func TestEvsMirrorCacheCountsGitStores(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId := evsTestId("repo")
	aId, a := evsMirrorCacheTestSegment("a", 1000)
	bId, b := evsMirrorCacheTestSegment("b", 1000)
	evsMirrorCacheTestPut(t, test, repoId, aId, a, 0)
	test.clock.advance(2 * time.Minute)
	evsMirrorCacheTestPut(t, test, repoId, bId, b, 0)
	if err := test.client.countGitStores(1 << 40); err != nil {
		t.Fatal(err)
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.FileCount != 2 || usage.GitStoreByteCount != 1<<40 {
		t.Fatalf("with no cap: %+v", usage)
	}
	if err := test.client.countGitStores(100); err != nil {
		t.Fatal(err)
	}
	if err := test.client.SetCacheCap(int64(len(a)+len(b)) + 200); err != nil {
		t.Fatal(err)
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.FileCount != 2 || usage.ByteCount != int64(len(a)+len(b))+100 || usage.PinnedByteCount != 100 {
		t.Fatalf("within the cap: %+v", usage)
	}
	if err := test.client.countGitStores(500); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string][]byte{"a": aId, "b": bId} {
		if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, id); indexed != (name == "b") || stored != indexed {
			t.Fatalf("%s once the stores grew: indexed %v, stored %v", name, indexed, stored)
		}
	}
}

// Past the cap the least recently used clean file goes first, by its coarse access, and no more than the cap asks:
// a file read again is younger for it. A lower cap evicts at once; none is no cap.
func TestEvsMirrorCacheEvictsLeastRecentlyUsedFirst(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId := evsTestId("repo")
	aId, a := evsMirrorCacheTestSegment("a", 1000)
	bId, b := evsMirrorCacheTestSegment("b", 1000)
	cId, c := evsMirrorCacheTestSegment("c", 1000)
	evsMirrorCacheTestPut(t, test, repoId, aId, a, 0)
	test.clock.advance(2 * time.Minute)
	evsMirrorCacheTestPut(t, test, repoId, bId, b, 0)
	test.clock.advance(2 * time.Minute)
	evsMirrorCacheTestPut(t, test, repoId, cId, c, 0)
	test.clock.advance(2 * time.Minute)
	// a used again: younger than b and c now
	evsMirrorCacheTestPut(t, test, repoId, aId, a, 0)
	usage := evsMirrorCacheTestUsage(t, test)
	if usage.CapByteCount != 0 || usage.ByteCount != int64(len(a)+len(b)+len(c)) || usage.FileCount != 3 || usage.PinnedByteCount != 0 {
		t.Fatalf("usage before a cap %+v", usage)
	}
	// none is no cap: nothing goes
	if err := test.client.SetCacheCap(0); err != nil {
		t.Fatal(err)
	}
	if evsMirrorCacheTestUsage(t, test).FileCount != 3 {
		t.Fatal("a cache with no cap evicted")
	}
	if err := test.client.SetCacheCap(-1); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("a negative cap: %v", err)
	}
	// room for two and a half: b, the least recently used, alone goes
	if err := test.client.SetCacheCap(int64(len(a)+len(b)) + 500); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"a": true, "b": false, "c": true} {
		id := map[string][]byte{"a": aId, "b": bId, "c": cId}[name]
		indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, id)
		if indexed != want || stored != want {
			t.Fatalf("%s: indexed %v, stored %v, want %v", name, indexed, stored, want)
		}
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.ByteCount != int64(len(a)+len(c)) || usage.FileCount != 2 {
		t.Fatalf("usage after the first eviction %+v", usage)
	}
	// room for one: c, older than a, goes
	if err := test.client.SetCacheCap(int64(len(a))); err != nil {
		t.Fatal(err)
	}
	if indexed, _ := evsMirrorCacheTestHeld(t, test, repoId, cId); indexed {
		t.Fatal("c outlived a younger a")
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, aId); !indexed || !stored {
		t.Fatal("a, the most recently used, was evicted")
	}
	// the index is the sealed store's: a client made again over the same store reads it back
	again := newEvsTestClient(t, http.NotFoundHandler(), test.client.args.Store)
	again.client.settings.CachePageCount = 64
	if usage := evsMirrorCacheTestUsage(t, again); usage.FileCount != 1 || usage.ByteCount != int64(len(a)) {
		t.Fatalf("the index read again %+v", usage)
	}
	// the page count is the one it was made with, whatever the settings say now
	cache := again.client.mirrorCache()
	cache.lock.Lock()
	pageCount := len(cache.pages)
	cache.lock.Unlock()
	if pageCount != 4 {
		t.Fatalf("the index read again on %d pages", pageCount)
	}
}

// FS-130's eviction case on its default 2 GiB: past the cap only clean, unpinned files go, the oldest first; a pinned
// file, a control repo's, a read record's version and a queued write stay, whatever their age, so a queue may hold the
// cache past its cap; a queued write once delivered is clean and goes as any other.
func TestEvsMirrorCacheEvictionPast2GiBNeverTouchesAPinnedFileOrAQueuedWrite(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	const gib = int64(1024 * 1024 * 1024)
	if err := test.client.SetCacheCap(2 * gib); err != nil {
		t.Fatal(err)
	}
	repoId := evsTestId("repo")
	queuedId := bytes.Repeat([]byte{0x11}, 32)
	controlId := bytes.Repeat([]byte{0x22}, 32)
	oldId := bytes.Repeat([]byte{0x33}, 32)
	newId := bytes.Repeat([]byte{0x44}, 32)
	versionName := "ver/0123456789abcdef0123456789abcdef"
	// the queued write and the pinned files are the oldest of all
	evsMirrorCacheTestEntry(t, test, repoId, evsCacheSegment, evsCacheSegmentName(queuedId), 3*gib/4, EvsCachePinQueued)
	evsMirrorCacheTestEntry(t, test, repoId, evsCacheSegment, evsCacheSegmentName(controlId), gib/2, EvsCachePinControl)
	evsMirrorCacheTestEntry(t, test, repoId, evsCacheVersion, versionName, gib/4, EvsCachePinRecord)
	test.clock.advance(time.Minute)
	// 2 GiB exactly: nothing goes
	evsMirrorCacheTestEntry(t, test, repoId, evsCacheSegment, evsCacheSegmentName(oldId), gib/2, 0)
	if usage := evsMirrorCacheTestUsage(t, test); usage.ByteCount != 2*gib || usage.FileCount != 4 {
		t.Fatalf("usage at 2 GiB %+v", usage)
	}
	test.clock.advance(time.Minute)
	// past 2 GiB: the oldest clean file goes, and only it, though every pinned one is older
	evsMirrorCacheTestEntry(t, test, repoId, evsCacheSegment, evsCacheSegmentName(newId), gib/2, 0)
	usage := evsMirrorCacheTestUsage(t, test)
	if usage.ByteCount != 2*gib || usage.PinnedByteCount != 3*gib/2 || usage.QueuedByteCount != 3*gib/4 || usage.FileCount != 4 {
		t.Fatalf("usage past 2 GiB %+v", usage)
	}
	for name, want := range map[string]bool{"queued": true, "control": true, "old": false, "new": true} {
		id := map[string][]byte{"queued": queuedId, "control": controlId, "old": oldId, "new": newId}[name]
		if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, id); indexed != want || stored != want {
			t.Fatalf("%s: indexed %v, stored %v, want %v", name, indexed, stored, want)
		}
	}
	// another queued gigabyte: the clean half goes, nothing pinned does, and the queue holds the cache past its cap
	test.clock.advance(time.Minute)
	moreId := bytes.Repeat([]byte{0x55}, 32)
	evsMirrorCacheTestEntry(t, test, repoId, evsCacheSegment, evsCacheSegmentName(moreId), gib, EvsCachePinQueued)
	usage = evsMirrorCacheTestUsage(t, test)
	if usage.ByteCount != 5*gib/2 || usage.PinnedByteCount != usage.ByteCount || usage.QueuedByteCount != 7*gib/4 || usage.FileCount != 4 {
		t.Fatalf("a queue past the cap %+v", usage)
	}
	if indexed, _ := evsMirrorCacheTestHeld(t, test, repoId, newId); indexed {
		t.Fatal("a clean file outlived a queued write's room")
	}
	for _, id := range [][]byte{queuedId, controlId, moreId} {
		if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, id); !indexed || !stored {
			t.Fatalf("a pinned file %x was evicted", id[:2])
		}
	}
	// the first queued write delivered: clean, and the oldest, so it goes, and the cache is within its cap again
	if err := test.client.cacheDeliveredSegment(repoId, queuedId); err != nil {
		t.Fatal(err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, queuedId); indexed || stored {
		t.Fatal("a delivered write stayed past the cap")
	}
	usage = evsMirrorCacheTestUsage(t, test)
	if usage.ByteCount != 7*gib/4 || usage.QueuedByteCount != gib || usage.FileCount != 3 {
		t.Fatalf("after the delivery %+v", usage)
	}
}

// A queued write's segment, put by the write queue (storage-queue) with the queued pin, outlives any cap until its push
// is delivered, and then is clean and goes as any other; a segment whose bytes are not its id is refused at the put.
func TestEvsMirrorCacheKeepsAQueuedWriteUntilItIsDelivered(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId := evsTestId("repo")
	queuedId, queued := evsMirrorCacheTestSegment("queued", 2000)
	if err := test.client.cacheQueuedSegment(repoId, queuedId, bytes.NewReader(queued), int64(len(queued))); err != nil {
		t.Fatal(err)
	}
	otherId, _ := evsMirrorCacheTestSegment("other", 2000)
	if err := test.client.cacheQueuedSegment(repoId, otherId, bytes.NewReader(queued), int64(len(queued))); !errors.Is(err, ErrEvsMirrorObjectInvalid) {
		t.Fatalf("a queued segment under another id: %v", err)
	}
	if err := test.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, queuedId); !indexed || !stored {
		t.Fatal("a queued write was evicted")
	}
	usage := evsMirrorCacheTestUsage(t, test)
	if usage.ByteCount != int64(len(queued)) || usage.QueuedByteCount != usage.ByteCount || usage.PinnedByteCount != usage.ByteCount {
		t.Fatalf("a queued write past the cap %+v", usage)
	}
	if err := test.client.cacheDeliveredSegment(repoId, queuedId); err != nil {
		t.Fatal(err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, queuedId); indexed || stored {
		t.Fatal("a delivered write outlived the cap")
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.ByteCount != 0 || usage.QueuedByteCount != 0 {
		t.Fatalf("after the delivery %+v", usage)
	}
}

// A repo kept offline pins what the cache holds of it and what it takes from then on; let go, it is evicted as any.
func TestEvsMirrorCacheKeepsARepoOffline(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	kept := evsTestId("kept")
	other := evsTestId("other")
	keptId, keptContent := evsMirrorCacheTestSegment("kept", 1000)
	otherId, otherContent := evsMirrorCacheTestSegment("other", 1000)
	evsMirrorCacheTestPut(t, test, kept, keptId, keptContent, 0)
	if err := test.client.SetCacheKeepOffline(kept, true); err != nil {
		t.Fatal(err)
	}
	if offline, err := test.client.CacheKeptOffline(kept); err != nil || !offline {
		t.Fatalf("kept offline: %v %v", offline, err)
	}
	test.clock.advance(time.Minute)
	laterId, later := evsMirrorCacheTestSegment("later", 1000)
	evsMirrorCacheTestPut(t, test, kept, laterId, later, 0)
	test.clock.advance(time.Minute)
	evsMirrorCacheTestPut(t, test, other, otherId, otherContent, 0)
	// a cap of nothing past the pins: the other repo's younger file goes, the kept repo's older ones stay
	if err := test.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if indexed, _ := evsMirrorCacheTestHeld(t, test, other, otherId); indexed {
		t.Fatal("the other repo's file stayed")
	}
	for _, id := range [][]byte{keptId, laterId} {
		if indexed, stored := evsMirrorCacheTestHeld(t, test, kept, id); !indexed || !stored {
			t.Fatal("a kept repo's file was evicted")
		}
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.PinnedByteCount != int64(len(keptContent)+len(later)) {
		t.Fatalf("usage %+v", usage)
	}
	// the choice is the sealed store's
	again := newEvsTestClient(t, http.NotFoundHandler(), test.client.args.Store)
	if offline, err := again.client.CacheKeptOffline(kept); err != nil || !offline {
		t.Fatalf("kept offline, read again: %v %v", offline, err)
	}
	// let go: evicted at once past the cap
	if err := test.client.SetCacheKeepOffline(kept, false); err != nil {
		t.Fatal(err)
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.FileCount != 0 || usage.ByteCount != 0 {
		t.Fatalf("usage once let go %+v", usage)
	}
}

func TestEvsMirrorCacheRefillsAnIndexedSegmentAfterAnInterruptedWrite(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId := evsTestId("interrupted")
	segmentId, content := evsMirrorCacheTestSegment("interrupted", 1000)
	evsMirrorCacheTestPut(t, test, repoId, segmentId, content, 0)
	store, err := test.client.mirrorCache().repoStore(repoId)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the durable state of a kill between committing the index and committing the file.
	if err := store.Remove(evsCacheSegmentName(segmentId)); err != nil {
		t.Fatal(err)
	}
	again := newEvsTestClient(t, http.NotFoundHandler(), test.client.args.Store)
	evsMirrorCacheTestPut(t, again, repoId, segmentId, content, 0)
	if indexed, stored := evsMirrorCacheTestHeld(t, again, repoId, segmentId); !indexed || !stored {
		t.Fatal("a refetch did not restore the segment")
	}
	if usage := evsMirrorCacheTestUsage(t, again); usage.FileCount != 1 || usage.ByteCount != int64(len(content)) {
		t.Fatalf("usage after the refetch: %+v", usage)
	}
}

func TestEvsMirrorCacheUsesTheDurableOfflineChoiceAfterRestart(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId := evsTestId("durable offline choice")
	segmentId, content := evsMirrorCacheTestSegment("before the offline choice", 1000)
	evsMirrorCacheTestPut(t, test, repoId, segmentId, content, 0)
	// The choice committed before any page recorded the pin.
	if err := test.client.mirrorCache().writeOfflineWithLock(map[Id]bool{repoId: true}); err != nil {
		t.Fatal(err)
	}
	again := newEvsTestClient(t, http.NotFoundHandler(), test.client.args.Store)
	if err := again.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, again, repoId, segmentId); !indexed || !stored {
		t.Fatal("the persisted offline choice did not protect the segment")
	}

	laterId, later := evsMirrorCacheTestSegment("after the offline choice", 1000)
	evsMirrorCacheTestPut(t, again, repoId, laterId, later, 0)
	// Removing the choice committed before pages carrying its pin could be updated.
	if err := again.client.mirrorCache().writeOfflineWithLock(map[Id]bool{}); err != nil {
		t.Fatal(err)
	}
	last := newEvsTestClient(t, http.NotFoundHandler(), test.client.args.Store)
	if err := last.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if usage := evsMirrorCacheTestUsage(t, last); usage.FileCount != 0 || usage.PinnedByteCount != 0 {
		t.Fatalf("usage after clearing the persisted offline choice: %+v", usage)
	}
}

// What a full sync holds is the mirror's own family's: the cache never evicts or counts it, a family's listing never
// shows a cache-only file, and a segment the cache holds moves into the family at the sync, leaving the cache; a
// cached copy that is not its id's is dropped, never moved. Forget takes the cache with the mirror.
func TestEvsMirrorCacheLeavesWhatASyncHoldsToTheMirror(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId := evsTestId("repo")
	mirror, err := test.client.Mirror(repoId)
	if err != nil {
		t.Fatal(err)
	}
	syncedId, synced := evsMirrorCacheTestSegment("synced", 3000)
	if err := mirror.Put(EvsMirrorSegmentKey(syncedId), bytes.NewReader(synced)); err != nil {
		t.Fatal(err)
	}
	cachedId, cached := evsMirrorCacheTestSegment("cached", 1000)
	evsMirrorCacheTestPut(t, test, repoId, cachedId, cached, 0)
	// the family holds the sync's segment alone, and the cache counts its own alone
	keys, err := mirror.List(EvsMirrorSegments, nil)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].ObjectId, syncedId) {
		t.Fatalf("the family lists %+v, %v", keys, err)
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.ByteCount != int64(len(cached)) || usage.FileCount != 1 {
		t.Fatalf("usage %+v", usage)
	}
	// the smallest cap: the cache's own goes, the sync's stays
	if err := test.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if held, err := mirror.Has(EvsMirrorSegmentKey(syncedId)); err != nil || !held {
		t.Fatalf("the sync's segment: %v %v", held, err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, cachedId); indexed || stored {
		t.Fatal("the cache's own outlived the cap")
	}
	if err := test.client.SetCacheCap(0); err != nil {
		t.Fatal(err)
	}
	// a cached segment a sync needs moves into the family
	movedId, moved := evsMirrorCacheTestSegment("moved", 2000)
	evsMirrorCacheTestPut(t, test, repoId, movedId, moved, 0)
	put := func(segmentId []byte) func(body io.Reader) error {
		return func(body io.Reader) error {
			return mirror.Put(EvsMirrorSegmentKey(segmentId), body)
		}
	}
	if ok, err := test.client.cacheMoveSegment(repoId, movedId, put(movedId)); err != nil || !ok {
		t.Fatalf("the move: %v %v", ok, err)
	}
	if held, err := mirror.Has(EvsMirrorSegmentKey(movedId)); err != nil || !held {
		t.Fatal("the moved segment is not the family's")
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, movedId); indexed || stored {
		t.Fatal("the moved segment stayed in the cache")
	}
	// none to move: the sync reads evs
	if ok, err := test.client.cacheMoveSegment(repoId, movedId, put(movedId)); err != nil || ok {
		t.Fatalf("a second move: %v %v", ok, err)
	}
	// a copy whose bytes are not its id's is dropped, not moved
	badId, bad := evsMirrorCacheTestSegment("bad", 1000)
	evsMirrorCacheTestPut(t, test, repoId, badId, bad, 0)
	otherId, _ := evsMirrorCacheTestSegment("other", 1000)
	if ok, err := test.client.cacheMoveSegment(repoId, badId, put(otherId)); err != nil || ok {
		t.Fatalf("a move under another id: %v %v", ok, err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, badId); indexed || stored {
		t.Fatal("a copy the family refused stayed in the cache")
	}
	if held, _ := mirror.Has(EvsMirrorSegmentKey(otherId)); held {
		t.Fatal("the family took bytes that are not its id's")
	}
	// a segment whose bytes are not its id is refused at the put
	if err := test.client.cacheSegment(repoId, otherId, bytes.NewReader(bad), int64(len(bad)), 0); !errors.Is(err, ErrEvsMirrorObjectInvalid) {
		t.Fatalf("a segment under another id: %v", err)
	}
	if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, otherId); indexed || stored {
		t.Fatal("a refused segment left its entry or file")
	}
	// Forget takes the cache's files with the mirror; the index drops what it finds gone
	lostId, lost := evsMirrorCacheTestSegment("lost", 1000)
	evsMirrorCacheTestPut(t, test, repoId, lostId, lost, 0)
	if err := mirror.Forget(); err != nil {
		t.Fatal(err)
	}
	if _, stored := evsMirrorCacheTestHeld(t, test, repoId, lostId); stored {
		t.Fatal("Forget left the cache's file")
	}
	if err := test.client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if usage := evsMirrorCacheTestUsage(t, test); usage.FileCount != 0 {
		t.Fatalf("the index after Forget and an eviction %+v", usage)
	}
}

// A store's hints as a holder's transport carries them, for the rule that only another device's store is cached.
type evsMirrorCacheTestHolderTransport struct {
	http.RoundTripper
	holderId Id
}

func (self *evsMirrorCacheTestHolderTransport) HintHolderId() Id {
	return self.holderId
}

func (self *evsMirrorCacheTestHolderTransport) FeedHints(ctx context.Context, lane *PushHolderLane, opened func()) (func(), error) {
	return func() {}, nil
}

// Only a client whose store another device holds caches (Community; Pro and Team unchanged): the hosted store, an
// endpoint that is not peer-authenticated and the device's own store cache nothing, a written segment among them.
func TestEvsMirrorCacheIsCommunitysAlone(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	own := test.client.args.Identity().SidecarId
	holder := evsTestId("holder")
	transport := &evsTestTransport{handler: http.NotFoundHandler()}
	cases := []struct {
		name     string
		endpoint *StorageEndpoint
		want     bool
	}{
		{name: "hosted", want: false},
		{name: "a token's endpoint", endpoint: &StorageEndpoint{Url: "https://evs.example", Transport: &evsMirrorCacheTestHolderTransport{RoundTripper: transport, holderId: holder}, Token: test.tokens.token}, want: false},
		{name: "no hints", endpoint: &StorageEndpoint{Url: "https://evs.example", Transport: transport, PeerAuthenticated: true}, want: false},
		{name: "its own store", endpoint: &StorageEndpoint{Url: "https://evs.example", Transport: &evsMirrorCacheTestHolderTransport{RoundTripper: transport, holderId: own}, PeerAuthenticated: true}, want: false},
		{name: "another device's store", endpoint: &StorageEndpoint{Url: "https://evs.example", Transport: &evsMirrorCacheTestHolderTransport{RoundTripper: transport, holderId: holder}, PeerAuthenticated: true}, want: true},
	}
	repoId := evsTestId("repo")
	for _, each := range cases {
		if each.endpoint != nil {
			if err := test.client.SetStoreEndpoint(*each.endpoint); err != nil {
				t.Fatal(err)
			}
		}
		holderId, ok := test.client.cacheHolder()
		if ok != each.want || (ok && holderId != holder) {
			t.Fatalf("%s: caches %v for %s", each.name, ok, holderId)
		}
		if usage := evsMirrorCacheTestUsage(t, test); usage.Active != each.want {
			t.Fatalf("%s: active %v", each.name, usage.Active)
		}
		segmentId, content := evsMirrorCacheTestSegment(each.name, 500)
		test.client.cacheWrittenSegment(repoId, segmentId, BlobOf(content))
		if indexed, stored := evsMirrorCacheTestHeld(t, test, repoId, segmentId); indexed != each.want || stored != each.want {
			t.Fatalf("%s: a written segment cached %v %v", each.name, indexed, stored)
		}
	}
}

// D-CORE-24's caps: none on a desktop, 2 GiB on phones and browsers, each the storage settings' own number.
func TestEvsMirrorCacheCapIsTheLegsStorageSetting(t *testing.T) {
	if got, want := DefaultEvsSettings().CacheByteCount, DefaultSidecarStorageSettings().CacheByteCount; got != want {
		t.Fatalf("the evs client's cap %d, the storage settings' %d", got, want)
	}
	appHost := DefaultSidecarStorageSettings()
	ApplyAppHostStorageSettings(appHost)
	if appHost.CacheByteCount != 2*1024*1024*1024 {
		t.Fatalf("an app host's cap %d", appHost.CacheByteCount)
	}
	test := evsMirrorCacheTestClient(t)
	if usage := evsMirrorCacheTestUsage(t, test); usage.CapByteCount != DefaultEvsSettings().CacheByteCount {
		t.Fatalf("a client's first cap %d", usage.CapByteCount)
	}
	// the settings check takes none as a cap and refuses a negative one
	settings := DefaultEvsSettings()
	settings.CacheByteCount = 0
	if err := checkSettingsNumbers("EvsSettings", reflect.ValueOf(settings).Elem(), false); err != nil {
		t.Fatalf("no cap: %v", err)
	}
	settings.CacheByteCount = -1
	if err := checkSettingsNumbers("EvsSettings", reflect.ValueOf(settings).Elem(), false); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("a negative cap: %v", err)
	}
	settings = DefaultEvsSettings()
	settings.CachePageCount = 0
	if err := checkSettingsNumbers("EvsSettings", reflect.ValueOf(settings).Elem(), false); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("no pages: %v", err)
	}
}
