//go:build !ios_extension

// §53.4's search shard tables row: a shard's tables are read once per file version and kept in the search cache's
// decoded state within its memory limit. Counted by the opens of the kept record's sealed frames, over FS-109's
// documents, whose doc table spans the shard's frames.

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// A gkm that gives no key, as one whose device lost the repo's right.
type testShardNoKeys struct {
	evsTestReadGkm
}

var errTestShardNoKeys = errors.New("test gkm: no key")

func (self *testShardNoKeys) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	return nil, errTestShardNoKeys
}

// The world's ref opened as one search opens it, its reads closed with the test.
func (self *testStageWorld) openedRef(tb testing.TB, keys GkmClient) *searchOpenedRef {
	tb.Helper()
	opened := &searchOpenedRef{
		engine: &SearchEngine{args: SearchEngineArgs{Cache: self.cache}}, repoId: self.repoId, refId: self.refId,
		snap: &SearchSyncSnapshot{ref: self.ref}, source: &searchRankSource{companion: self.companion}, keys: keys,
	}
	tb.Cleanup(func() {
		for _, read := range opened.reads {
			read.Close()
		}
	})
	return opened
}

// The sealed frames opened since the store's count was reset.
func (self *testStageWorld) openedFrameCount(key SearchCacheKey) int {
	total := 0
	for _, count := range self.store.frameOpens(key) {
		total += count
	}
	return total
}

// A second search over a shard reads none of its tables, and reads its lists as the first did; a shard replaced by a
// later version, removed and fetched again, or left behind by a lock has its tables read again.
func TestSearchesReadAShardsTablesOnceAVersion(t *testing.T) {
	ctx := context.Background()
	world := newTestStageWorld(t, false)
	keys := &evsTestReadGkm{newest: 1}
	const startDay = 20340
	file := testFs109Shards(t, world.repoId, world.refId, testFs109ShardDocCount, startDay, nil)[0]
	held := world.stage(t, 0, 1, startDay, file)
	_, key := world.shardFile(0, 1, startDay, file)
	open := func(held *SearchManifestFile, key SearchCacheKey) (*indexShardReader, int) {
		t.Helper()
		world.store.reset()
		source, err := world.openedRef(t, keys).shardSource(ctx, held, 0)
		if err != nil {
			t.Fatal(err)
		}
		return source.reader, world.openedFrameCount(key)
	}
	first, firstCount := open(held, key)
	if firstCount < 5 {
		t.Fatalf("a first open read %d frames: the shard's tables span too few to count", firstCount)
	}
	second, secondCount := open(held, key)
	if secondCount != 0 {
		t.Errorf("a second search read %d frames of the shard's tables, %d the first time", secondCount, firstCount)
	}
	if !reflect.DeepEqual(first.layout, second.layout) {
		t.Error("the second search's tables differ from the first's")
	}
	block := first.layout.blocks[len(first.layout.blocks)/2]
	lists := [][]uint32{}
	for _, reader := range []*indexShardReader{first, second} {
		location, ok, err := reader.lookup(block.firstKey)
		if err != nil || !ok {
			t.Fatalf("the key at a block's start: %t %v", ok, err)
		}
		list, err := reader.list(location)
		if err != nil {
			t.Fatal(err)
		}
		lists = append(lists, list.all())
	}
	if len(lists[0]) == 0 || !reflect.DeepEqual(lists[0], lists[1]) {
		t.Errorf("a key's documents: %d and %d", len(lists[0]), len(lists[1]))
	}

	replaced := world.stage(t, 0, 2, startDay, file)
	_, replacedKey := world.shardFile(0, 2, startDay, file)
	if _, count := open(replaced, replacedKey); count != firstCount {
		t.Errorf("a later version's first open read %d frames, not %d", count, firstCount)
	}
	if err := world.cache.Remove(key); err != nil {
		t.Fatal(err)
	}
	if _, err := world.openedRef(t, keys).shardSource(ctx, held, 0); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("a removed shard opened from its kept tables: %v", err)
	}
	held = world.stage(t, 0, 1, startDay, file)
	if _, count := open(held, key); count != firstCount {
		t.Errorf("a shard fetched again: its first open read %d frames, not %d", count, firstCount)
	}
	world.cache.Locked()
	if held := world.cache.decoded.heldByteCount(); held != 0 {
		t.Fatalf("%d B decoded after a lock", held)
	}
	if _, count := open(held, key); count != firstCount {
		t.Errorf("after a lock: %d frames, not %d", count, firstCount)
	}
}

// A search with no key to a shard is refused whatever tables an earlier search kept.
func TestAKeptShardLayoutOpensForNoOneWithoutTheKey(t *testing.T) {
	ctx := context.Background()
	world := newTestStageWorld(t, false)
	const startDay = 20340
	file := testFs109Shards(t, world.repoId, world.refId, testFs109ShardDocCount, startDay, nil)[0]
	held := world.stage(t, 0, 1, startDay, file)
	if _, err := world.openedRef(t, &evsTestReadGkm{newest: 1}).shardSource(ctx, held, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := world.openedRef(t, &testShardNoKeys{}).shardSource(ctx, held, 0); !errors.Is(err, errTestShardNoKeys) {
		t.Errorf("a shard opened with no key: %v", err)
	}
}

// Kept tables stay within the decoded state's memory limit: they push the least recently used out, and tables past the
// limit alone serve their search and are not kept.
func TestShardLayoutsStayWithinTheDecodedMemory(t *testing.T) {
	ctx := context.Background()
	world := newTestStageWorld(t, false)
	keys := &evsTestReadGkm{newest: 1}
	const startDay = 20340
	file := testFs109Shards(t, world.repoId, world.refId, testFs109ShardDocCount, startDay, nil)[0]
	opened := world.openedRef(t, keys)
	held := []*SearchManifestFile{}
	for n := range uint32(3) {
		held = append(held, world.stage(t, n, 1, startDay, file))
	}
	world.cache.decoded.drop()
	source, err := opened.shardSource(ctx, held[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	layoutByteCount := world.cache.decoded.heldByteCount()
	if least := int64(8 * source.reader.documentCount()); layoutByteCount < least {
		t.Fatalf("tables of %d documents counted as %d B", source.reader.documentCount(), layoutByteCount)
	}
	world.cache.decoded.maxByteCount = 2 * layoutByteCount
	for index, file := range held {
		if _, err := opened.shardSource(ctx, file, uint32(index)); err != nil {
			t.Fatal(err)
		}
	}
	if held := world.cache.decoded.heldByteCount(); held != 2*layoutByteCount {
		t.Errorf("three shards' tables hold %d B, two fit in %d", held, 2*layoutByteCount)
	}
	world.cache.decoded.drop()
	world.cache.decoded.maxByteCount = layoutByteCount - 1
	if _, err := opened.shardSource(ctx, held[0], 0); err != nil {
		t.Errorf("tables past the limit: %v", err)
	}
	if held := world.cache.decoded.heldByteCount(); held != 0 {
		t.Errorf("tables past the limit keep %d B", held)
	}
}

// A value decoded while its file is dropped is answered to its caller and not kept, so nothing decoded from a file
// outlives it.
func TestADecodedValueDroppedWhileItDecodesIsNotKept(t *testing.T) {
	drops := map[string]func(cache *searchDecodedCache){
		"its file's removal": func(cache *searchDecodedCache) { cache.dropPrefix("repo/file") },
		"a lock":             func(cache *searchDecodedCache) { cache.drop() },
	}
	for label, drop := range drops {
		cache := newSearchDecodedCache(1024)
		value, err := cache.get("repo/file/1#0", func() (any, int64, error) {
			drop(cache)
			return "tables", 6, nil
		})
		if err != nil || value != "tables" {
			t.Errorf("%s: %v %v", label, value, err)
		}
		if held := cache.heldByteCount(); held != 0 {
			t.Errorf("%s: %d B kept of a file that is gone", label, held)
		}
	}
}
