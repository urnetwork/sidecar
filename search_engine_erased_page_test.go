//go:build !ios_extension && !sidecar_http

package sidecar

// An erasure that lands while a search computes a page (search_engine.go's nextReporting), for the search's own caller
// and for an agent's call (search_tools.go, which the browser worker's build leaves out).

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// A key client that calls asked before it gives each key, as another task of the device may run between a page's reads.
type testAskedReadGkm struct {
	evsTestReadGkm
	asked func()
}

func (self *testAskedReadGkm) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	self.asked()
	return self.evsTestReadGkm.RepoKey(ctx, repoId, generation)
}

// An erasure applied while a page is computed takes the files the page reads, a shard it has open or the one it opens
// next. The page then answers that its search ended, and an agent's call that gave no cursor out begins another, which
// answers with what is left. A file that is gone before the erasure ends the searches it reached ends the page too.
func TestSearchEnginePageEndsWithAnErasureUnderIt(t *testing.T) {
	for _, test := range []struct {
		name string
		// whether the erasure takes the shard the page has open, or the one it is opening
		open bool
		take func(world *testEngineWorld, key SearchCacheKey) error
	}{
		{name: "an open shard", open: true, take: testEraseReplaced},
		{name: "the next shard", take: testEraseReplaced},
		{name: "an open shard, its search not ended yet", open: true, take: func(world *testEngineWorld, key SearchCacheKey) error {
			err := world.sync.cache.cache.Remove(key)
			world.sync.cache.cache.endReads([]SearchCacheKey{key})
			return err
		}},
		{name: "the next shard, its search not ended yet", take: func(world *testEngineWorld, key SearchCacheKey) error {
			return world.sync.cache.cache.Remove(key)
		}},
	} {
		// a new world whose first page over all's two shards takes one of them, once
		begin := func() *testEngineWorld {
			world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/new.md", "harbor today"))
			testWriteTextAll(t, world.sync, 2, func(n int, index int) string {
				return fmt.Sprintf("harbor %d %d\n%s", n, index, testDistinctWords(n*3+index, 12000))
			})
			world.sync.round(t)
			keys := map[SearchCacheKey]bool{}
			for _, file := range world.sync.snapshot(t).Files() {
				if path, ok := indexParsePath(file.Path, false); ok && path.kind == indexPathAllShard {
					keys[SearchCacheKey{RepoId: world.sync.repoId, RefId: world.sync.refId, Path: file.Path, Version: file.Version}] = true
				}
			}
			if len(keys) != 2 {
				t.Fatalf("%s: %d shards of all held", test.name, len(keys))
			}
			taken := false
			world.engine.args.Gkm = &testAskedReadGkm{evsTestReadGkm: evsTestReadGkm{newest: 1}, asked: func() {
				open := testOpenReadKeys(world.sync.cache.cache)
				open = slices.DeleteFunc(open, func(key SearchCacheKey) bool { return !keys[key] })
				if taken || len(open) != 1 {
					return
				}
				taken = true
				for key := range keys {
					if (key == open[0]) == test.open {
						if err := test.take(world, key); err != nil {
							t.Errorf("%s: %v", test.name, err)
						}
					}
				}
			}}
			t.Cleanup(func() {
				if !taken {
					t.Errorf("%s: no page had one shard open and opened another", test.name)
				}
			})
			return world
		}

		world := begin()
		session := evsTestId("session")
		stream, token, err := world.engine.SearchIn(t.Context(), session, &SearchRequest{Text: "harbor"})
		if err != nil {
			t.Fatal(err)
		}
		if hits, _, done, err := stream.Next(); !errors.Is(err, ErrSearchCursorExpired) || len(hits) != 0 || !done {
			t.Errorf("%s: the page answered %v, done %t, %v", test.name, testHitPaths(hits), done, err)
		}
		if _, err := world.engine.Resume(session, token); !errors.Is(err, ErrSearchCursorExpired) {
			t.Errorf("%s: the ended search's cursor answered %v", test.name, err)
		}

		world = begin()
		tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, nil)
		if err != nil {
			t.Fatal(err)
		}
		result, err := tools.Search(t.Context(), &SearchToolEnv{Session: session}, &SearchToolArgs{Query: "harbor"})
		if err != nil {
			t.Errorf("%s: an agent's search answered %v", test.name, err)
			continue
		}
		if len(result.Hits) == 0 {
			t.Errorf("%s: the search begun anew found nothing", test.name)
		}
	}
}

// The erasure as the device applies it: key's version is one a CLOSURE replaced.
func testEraseReplaced(world *testEngineWorld, key SearchCacheKey) error {
	return world.sync.cache.cache.ApplyErase(context.Background(), &SearchErase{RepoId: world.sync.repoId,
		ErasureId: evsTestId("erasure under a page"), Replaced: []SearchCacheKey{key}})
}

// The kept records open for a read now.
func testOpenReadKeys(cache *SearchCache) []SearchCacheKey {
	cache.stateLock.Lock()
	defer cache.stateLock.Unlock()
	keys := []SearchCacheKey{}
	for read := range cache.reads {
		keys = append(keys, read.frames.key)
	}
	return keys
}

// count bytes of words, others for each seed, so that a shard of them takes several frames.
func testDistinctWords(seed int, count int) string {
	random := rand.New(rand.NewPCG(uint64(seed), 7))
	text := strings.Builder{}
	for text.Len() < count {
		for range 7 {
			text.WriteByte("abcdefghijklmnopqrstuvwxyz0123456789"[random.IntN(36)])
		}
		text.WriteByte(' ')
	}
	return text.String()
}
