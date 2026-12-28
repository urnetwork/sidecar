//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a pass over the cache takes for an erased slot, and what it leaves (evs_mirror_cache_erased.go's takes, stays and
// order rows). Synthetic values only.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// The cached files of repoId with their names' first letters readable, sorted: each file's family and what follows it.
func evsCacheErasedTestNames(t *testing.T, client *EvsClient, repoId Id, labels map[string]string) []string {
	t.Helper()
	cache := client.mirrorCache()
	names := []string{}
	if err := cache.eachEntry(t.Context(), func(entry *evsCacheEntry) bool { return entry.repoId == repoId }, func(entry *evsCacheEntry, page int) error {
		held, err := func() (bool, error) {
			cache.lock.Lock()
			defer cache.lock.Unlock()
			return cache.fileExists(repoId, entry.name)
		}()
		if err != nil || !held {
			t.Fatalf("the index names %s, whose file is there %v: %v", labels[entry.name], held, err)
		}
		names = append(names, labels[entry.name])
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	return names
}

// A repo's cache of four versions: a and c read with slot one's copy, b and d with slot two's. a and b share a segment,
// a names a queued write's segment, and the others are each one version's own. Answers the files' labels by name.
func evsCacheErasedTestFill(t *testing.T, test *evsTestClient, repoId Id) map[string]string {
	t.Helper()
	labels := map[string]string{}
	object := func(kind evsCacheKind, name string, label string, pins EvsCachePin) string {
		evsMirrorCacheTestEntry(t, test, repoId, kind, name, 100, pins)
		labels[name] = label
		return name
	}
	slotOne := object(evsCacheSlot, evsCacheSlotName(evsTestId("slot one").Bytes()), "slot one", EvsCachePinOffline)
	slotTwo := object(evsCacheSlot, evsCacheSlotName(evsTestId("slot two").Bytes()), "slot two", 0)
	shared, _ := evsMirrorCacheTestSegment("shared", 10)
	queued, _ := evsMirrorCacheTestSegment("queued", 10)
	own, _ := evsMirrorCacheTestSegment("own", 10)
	versions := []struct {
		path    string
		objects []string
	}{
		{path: "a", objects: []string{
			object(evsCacheInline, evsCacheInlineName([]byte("a's inline record")), "a's inline record", EvsCachePinSearch),
			object(evsCacheSegment, evsCacheSegmentName(shared), "shared segment", 0),
			object(evsCacheSegment, evsCacheSegmentName(queued), "queued segment", EvsCachePinQueued),
			slotOne,
		}},
		{path: "b", objects: []string{evsCacheSegmentName(shared), slotTwo}},
		{path: "c", objects: []string{object(evsCacheRange, evsCacheRangeName(own, 0, 100), "c's range", EvsCachePinControl), slotOne}},
		{path: "d", objects: []string{object(evsCacheRange, evsCacheRangeName(own, 100, 100), "d's range", 0), slotTwo}},
	}
	cache := test.client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	for _, version := range versions {
		cached := &evsCachedVersion{refId: evsTestId("ref"), path: version.path, version: 1, objects: version.objects, cachedAt: test.clock.Now()}
		if _, _, err := cache.putVersionWithLock(repoId, cached, 0, test.clock.Now()); err != nil {
			t.Fatal(err)
		}
		labels[cache.versionName(cache.pathKeyOf(repoId, cached.refId, version.path), 1)] = "version " + version.path
	}
	return labels
}

// An erased slot takes its copy, the versions read with it and what they alone name, whatever pins it but a queued
// write; another version's objects, another slot's and another repo's copy of a slot of that name stay.
func TestEvsCacheDropsWhatAnErasedSlotOpened(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId, otherId := evsTestId("repo"), evsTestId("another repo")
	labels, otherLabels := evsCacheErasedTestFill(t, test, repoId), evsCacheErasedTestFill(t, test, otherId)
	before := evsCacheErasedTestNames(t, test.client, otherId, otherLabels)
	cache := test.client.mirrorCache()
	slots := map[string]bool{
		evsCacheSlotName(evsTestId("slot one").Bytes()):          true,
		evsCacheSlotName(evsTestId("a slot never read").Bytes()): true,
	}
	// a second pass over the same slots takes nothing more
	for range 2 {
		if err := cache.dropSlots(t.Context(), repoId, slots); err != nil {
			t.Fatal(err)
		}
		want := []string{"d's range", "queued segment", "shared segment", "slot two", "version b", "version d"}
		if left := evsCacheErasedTestNames(t, test.client, repoId, labels); !slices.Equal(left, want) {
			t.Fatalf("the cache holds %q, not %q", left, want)
		}
	}
	if after := evsCacheErasedTestNames(t, test.client, otherId, otherLabels); !slices.Equal(after, before) {
		t.Fatalf("the other repo's cache holds %q, not %q", after, before)
	}
}

// A cached version is held to the erasure ref's pin: read at it, or before it where the cache had applied the ERASEs
// through that pin and no reseed lowered it.
func TestEvsCachedVersionMatchesTheErasurePin(t *testing.T) {
	refId := evsTestId("erasure ref")
	start, other := EvsChainStart(evsTestId("repo"), refId), [32]byte{9}
	one, two := [32]byte{1}, [32]byte{2}
	at := func(version uint64, chain [32]byte) *EvsPin {
		return &EvsPin{RefId: refId, Version: version, Chain: chain}
	}
	lowered := at(2, two)
	lowered.Loss = &EvsPinLoss{FromVersion: 3}
	loweredToNone := at(0, start)
	loweredToNone.Loss = &EvsPinLoss{FromVersion: 3}
	throughTwo := &evsCacheErased{Version: 2, Chain: two}
	for _, row := range []struct {
		name    string
		version uint64
		chain   *[32]byte
		erased  *evsCacheErased
		pin     *EvsPin
		want    bool
	}{
		{name: "no pin then or now", version: 0, chain: nil, erased: nil, pin: nil, want: true},
		{name: "a pin then and none now", version: 1, chain: &one, erased: throughTwo, pin: nil, want: false},
		{name: "the ref found empty since", version: 0, chain: nil, erased: nil, pin: at(0, start), want: true},
		{name: "the ref lowered to empty", version: 0, chain: nil, erased: nil, pin: loweredToNone, want: false},
		{name: "the same pin", version: 2, chain: &two, erased: nil, pin: at(2, two), want: true},
		{name: "the same version of another history", version: 2, chain: &other, erased: throughTwo, pin: at(2, two), want: false},
		{name: "an ERASE since, not applied", version: 1, chain: &one, erased: nil, pin: at(2, two), want: false},
		{name: "an ERASE since, one before it applied", version: 1, chain: &one, erased: &evsCacheErased{Version: 1, Chain: one}, pin: at(2, two), want: false},
		{name: "an ERASE since, applied", version: 1, chain: &one, erased: throughTwo, pin: at(2, two), want: true},
		{name: "the first ERASE since, applied", version: 0, chain: nil, erased: throughTwo, pin: at(2, two), want: true},
		{name: "another history applied", version: 1, chain: &one, erased: &evsCacheErased{Version: 2, Chain: other}, pin: at(2, two), want: false},
		{name: "read past the pin", version: 3, chain: &other, erased: throughTwo, pin: at(2, two), want: false},
		{name: "a pin a reseed lowered", version: 1, chain: &one, erased: throughTwo, pin: lowered, want: false},
		{name: "read at a pin a reseed lowered", version: 2, chain: &two, erased: throughTwo, pin: lowered, want: true},
	} {
		cached := &evsCachedVersion{erasureVersion: row.version, erasureChain: row.chain, erased: row.erased}
		if match := cached.matchesErasurePin(row.pin); match != row.want {
			t.Errorf("%s: %v", row.name, match)
		}
	}
}

// A store that fails every write past the first few, as a process killed there would leave it.
type evsCacheErasedTestCut struct {
	SidecarStore
	// writes still allowed, negative for no limit
	left *int
}

func (self *evsCacheErasedTestCut) take() error {
	if *self.left == 0 {
		return ErrSidecarStoreFailed
	}
	*self.left -= 1
	return nil
}

func (self *evsCacheErasedTestCut) Directory(name string, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &evsCacheErasedTestCut{SidecarStore: store, left: self.left}, nil
}

func (self *evsCacheErasedTestCut) Remove(name string) error {
	if err := self.take(); err != nil {
		return err
	}
	return self.SidecarStore.Remove(name)
}

func (self *evsCacheErasedTestCut) Create(name string) (SidecarStoreWriter, error) {
	if err := self.take(); err != nil {
		return nil, err
	}
	return self.SidecarStore.Create(name)
}

// A pass cut at any write leaves the slot's copy while anything read with it is left, so the next one finds it and ends
// where an uncut pass does.
func TestEvsCacheDropsTheRestAfterACut(t *testing.T) {
	repoId := evsTestId("repo")
	slotOne := evsCacheSlotName(evsTestId("slot one").Bytes())
	want := []string{"d's range", "queued segment", "shared segment", "slot two", "version b", "version d"}
	for cut := 0; ; cut += 1 {
		if cut == 100 {
			t.Fatal("a pass of a few files never ended")
		}
		test := evsMirrorCacheTestClient(t)
		labels := evsCacheErasedTestFill(t, test, repoId)
		cache := test.client.mirrorCache()
		left := cut
		func() {
			cache.lock.Lock()
			defer cache.lock.Unlock()
			cache.component = &evsCacheErasedTestCut{SidecarStore: cache.component, left: &left}
		}()
		cutErr := cache.dropSlots(t.Context(), repoId, map[string]bool{slotOne: true})
		if cutErr != nil && !errors.Is(cutErr, ErrSidecarStoreFailed) {
			t.Fatalf("cut after %d writes: %v", cut, cutErr)
		}
		left = -1
		// as the next start reads it: from the files alone
		held := func() map[string]bool {
			cache.lock.Lock()
			defer cache.lock.Unlock()
			cache.loaded = false
			if err := cache.loadWithLock(); err != nil {
				t.Fatal(err)
			}
			held := map[string]bool{}
			for name, label := range labels {
				exists, err := cache.fileExists(repoId, name)
				if err != nil {
					t.Fatal(err)
				}
				held[label] = exists
			}
			return held
		}()
		if !held["slot one"] && (held["version a"] || held["version c"]) {
			t.Fatalf("cut after %d writes: the slot's copy went before the versions read with it", cut)
		}
		if err := cache.dropSlots(t.Context(), repoId, map[string]bool{slotOne: true}); err != nil {
			t.Fatal(err)
		}
		// an entry whose file the cut took goes at its next look
		func() {
			cache.lock.Lock()
			defer cache.lock.Unlock()
			for name := range labels {
				if _, isVersion := map[string]bool{"version a": true, "version b": true, "version c": true, "version d": true}[labels[name]]; isVersion {
					continue
				}
				if _, err := cache.heldWithLock(repoId, name); err != nil {
					t.Fatal(err)
				}
			}
		}()
		if names := evsCacheErasedTestNames(t, test.client, repoId, labels); !slices.Equal(names, want) {
			t.Fatalf("cut after %d writes and run again: %q, not %q", cut, names, want)
		}
		if cutErr == nil {
			return
		}
	}
}

// What is left of a store at home goes as a whole, but for what a queued write pins.
func TestEvsCacheLeftBehindGoesButForQueuedWrites(t *testing.T) {
	test := evsMirrorCacheTestClient(t)
	repoId, otherId := evsTestId("repo"), evsTestId("another repo")
	labels, otherLabels := evsCacheErasedTestFill(t, test, repoId), evsCacheErasedTestFill(t, test, otherId)
	if test.client.cacheLeftBehind() {
		t.Fatal("a client that knows of no move takes its cache for one that is left behind")
	}
	for range 2 {
		if err := test.client.mirrorCache().dropUnqueued(t.Context()); err != nil {
			t.Fatal(err)
		}
		for id, names := range map[Id]map[string]string{repoId: labels, otherId: otherLabels} {
			if left := evsCacheErasedTestNames(t, test.client, id, names); !slices.Equal(left, []string{"queued segment"}) {
				t.Fatalf("the cache still holds %q", left)
			}
		}
	}
}
