//go:build !ios_extension && !sidecar_http

package sidecar

// How many texts are kept for searches, and which go first (evs_search_text.go).

import (
	"strings"
	"testing"
	"time"
)

// The texts kept for searches stay within their byte bound: the ones read longest ago go first, and a version no read
// showed is never held.
func TestEvsSearchTextsKeepWhatWasReadLast(t *testing.T) {
	clock := newSearchTestClock()
	texts := newEvsSearchTexts(clock)
	repoId, otherId := evsTestId("repo"), evsTestId("other repo")
	keyOf := func(repoId Id, path string, version uint64) evsSearchTextKey {
		return evsSearchTextKey{repoId: repoId, refId: evsTestId("ref"), path: path, version: version}
	}
	const keep = time.Minute
	put := func(key evsSearchTextKey, byteCount int) {
		texts.put(key, []byte(strings.Repeat("a", byteCount)), texts.begin(), 100, keep)
	}
	check := func(what string, wantByteCount int64, held ...evsSearchTextKey) {
		t.Helper()
		if texts.byteCount != wantByteCount || len(texts.places) != len(held) || texts.order.Len() != len(held) {
			t.Fatalf("%s: %d bytes of %d texts held, want %d of %d", what, texts.byteCount, len(texts.places), wantByteCount, len(held))
		}
		for _, key := range held {
			if texts.places[key] == nil {
				t.Fatalf("%s: %s at %d is not held", what, key.path, key.version)
			}
		}
	}
	first, second, third := keyOf(repoId, "a.txt", 1), keyOf(repoId, "b.txt", 1), keyOf(otherId, "a.txt", 1)
	put(first, 40)
	put(first, 30)
	check("one version read twice", 30, first)
	if _, held := texts.get(keyOf(repoId, "a.txt", 2)); held {
		t.Fatal("a version no read showed is held")
	}
	put(second, 40)
	if content, held := texts.get(first); !held || len(content) != 30 {
		t.Fatalf("the first text is %q, %t", content, held)
	}
	put(third, 50)
	check("past the bound the text used longest ago goes", 80, first, third)
	put(keyOf(otherId, "large.txt", 1), 101)
	check("a text past the bound", 80, first, third)

	clock.advance(keep - time.Second)
	texts.get(third)
	clock.advance(time.Second)
	check("a text not used for as long as one is kept", 50, third)
	clock.advance(keep - time.Second)
	check("the time of the other's last use", 0)
	put(first, 10)
	clock.advance(keep)
	check("a text kept after all had gone", 0)

	put(first, 10)
	put(third, 20)
	texts.forget(repoId)
	check("a repo's erasure", 20, third)
	begun := texts.begin()
	texts.forget(repoId)
	texts.put(first, []byte("erased"), begun, 100, keep)
	check("an erasure during a read", 20, third)
	texts.drop(&otherId)
	check("a drop of one repo's cache", 0)
	put(first, 10)
	put(third, 20)
	texts.drop(nil)
	check("a drop of the whole cache", 0)
}
