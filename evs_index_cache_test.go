//go:build !ios_extension

package sidecar

// The index a head's searches share (evs_index_cache.go).

import (
	"context"
	"testing"
	"time"
)

// A run's searches at one head load its index once; another head, another policy, an erasure and disuse each load anew.
func TestEvsIndexCacheKeepsAHeadsIndex(t *testing.T) {
	clock := newSearchTestClock()
	cache := newEvsIndexCache(clock)
	repoId, otherId := evsTestId("repo"), evsTestId("other repo")
	keyAt := func(repoId Id, version uint64) evsIndexCacheKey {
		head := evsFileVersionHead{repoId: repoId, refId: evsTestId("ref"), version: version, chain: [32]byte{byte(version)}}
		return evsIndexCacheKey{content: head, index: head, policy: "policy"}
	}
	const keep = time.Minute
	loads := 0
	get := func(key evsIndexCacheKey, byteCount int64) {
		t.Helper()
		if value := cache.get(t.Context(), key, 100, keep, func() (any, int64) { loads += 1; return key.content.version, byteCount }); value != any(key.content.version) {
			t.Fatalf("the index of version %d is %v", key.content.version, value)
		}
	}
	check := func(what string, want int, wantByteCount int64) {
		t.Helper()
		if loads != want || cache.byteCount != wantByteCount {
			t.Fatalf("%s: %d loads with %d bytes held, want %d with %d", what, loads, cache.byteCount, want, wantByteCount)
		}
	}
	first := keyAt(repoId, 1)
	get(first, 40)
	get(first, 40)
	check("two searches of one head", 1, 40)
	held := func(key evsIndexCacheKey) any { return cache.held(key.content, key.policy) }
	if held(first) != any(uint64(1)) || held(keyAt(repoId, 2)) != nil || held(keyAt(otherId, 1)) != nil {
		t.Fatal("with the store away the index held is not the one kept")
	}
	judged := first
	judged.policy = "another policy"
	get(judged, 40)
	check("another policy", 2, 40)
	if held(first) != nil || held(judged) != any(uint64(1)) {
		t.Fatal("with the store away the index held is one judged under another policy")
	}
	get(keyAt(repoId, 2), 50)
	check("a newer head", 3, 50)
	get(first, 40)
	check("an older head, which takes nothing's place", 4, 50)
	get(keyAt(repoId, 2), 50)
	check("the newer head again", 4, 50)
	clock.advance(time.Second)
	get(keyAt(otherId, 1), 60)
	check("a second repo, past the bound", 5, 60)
	apart := keyAt(evsTestId("a repo git pushes to"), 1)
	apart.index = evsFileVersionHead{repoId: apart.content.repoId, refId: evsTestId("its index's ref"), version: 9}
	get(apart, 10)
	if held(apart) != any(uint64(1)) {
		t.Fatal("with the store away an index in a ref of its own is not found by the content it speaks for")
	}
	cache.forget(apart.content.repoId)
	loads -= 1
	get(keyAt(repoId, 3), 101)
	get(keyAt(repoId, 3), 101)
	check("an index past the bound", 7, 60)

	clock.advance(keep - time.Second)
	get(keyAt(otherId, 1), 60)
	clock.advance(keep - time.Second)
	check("one searched within its time", 7, 60)
	clock.advance(time.Second)
	check("one no search used", 7, 0)

	get(first, 40)
	cache.forget(otherId)
	check("another repo's erasure", 8, 40)
	cache.forget(repoId)
	check("its own repo's erasure", 8, 0)
	cache.get(t.Context(), first, 100, keep, func() (any, int64) { cache.forget(repoId); return "erased", 10 })
	check("an erasure during the load", 8, 0)
}

// Searches of one head share a load, and one whose own load was stopped fails no other.
func TestEvsIndexCacheSharesALoad(t *testing.T) {
	cache := newEvsIndexCache(newSearchTestClock())
	key := evsIndexCacheKey{content: evsFileVersionHead{repoId: evsTestId("repo"), version: 1}}
	for _, loaded := range []any{"index", nil} {
		started, finish, first := make(chan struct{}), make(chan struct{}), make(chan any, 1)
		go func() {
			first <- cache.get(context.Background(), key, 0, time.Minute, func() (any, int64) {
				close(started)
				<-finish
				return loaded, 1
			})
		}()
		<-started
		gone, cancel := context.WithCancel(t.Context())
		cancel()
		if value := cache.get(gone, key, 0, time.Minute, func() (any, int64) { return "never", 1 }); value != nil {
			t.Fatalf("a search that ended waits for %v", value)
		}
		second := make(chan any, 1)
		go func() {
			second <- cache.get(context.Background(), key, 0, time.Minute, func() (any, int64) { return "index", 1 })
		}()
		close(finish)
		if value := <-first; value != loaded {
			t.Fatalf("the first search read %v, want %v", value, loaded)
		}
		if value := <-second; value != "index" {
			t.Fatalf("beside a load of %v the second search read %v", loaded, value)
		}
	}
}
