//go:build !ios_extension && !sidecar_http

package sidecar

// What a device's search answers between an ERASE that took files of an index out of its cache and the round that
// fetches what the index lists by then (search_phase.go; §16.10's coverage row, §5.9's delete row).

import (
	"errors"
	"slices"
	"testing"
)

// Two writers' slots of one bucket, and an ERASE that names the slot key of the first's. Before the next round, which may
// be a minute off, the person's search and an agent's find the other writer's document and say that something is missing;
// each answered an error before. The round brings the file again, and nothing is missing.
func TestASearchGoesOnWithoutAnIndexFileAnErasureTook(t *testing.T) {
	synced := newTestSyncWorld(t, true)
	synced.source.slotKeyed = true
	writer := evsTestId("writer")
	synced.head.push(t, writer, testEngineDocument(t, "doc", 1, 1, "notes/harbor.md", "Harbor lights\nthe evening ferry"))
	synced.head.push(t, evsTestId("second writer"), testEngineDocument(t, "doc", 2, 1, "notes/ferry.md", "Ferry timetable\nthe harbor ferry leaves at noon"))
	synced.round(t)
	world := newTestEngineWorldOver(t, synced)
	tools, err := NewSearchTools(world.engine, evsTestId("network"), testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, uncovered int, paths ...string) {
		t.Helper()
		hits, progress := world.all(t, &SearchRequest{Text: "harbor"})
		if found := testHitPaths(hits); !slices.Equal(found, paths) || progress.Uncovered != uncovered {
			t.Fatalf("%s: a search finds %v with %d changes not yet searchable, want %v and %d", when, found, progress.Uncovered, paths, uncovered)
		}
		result, err := tools.Search(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchToolArgs{Query: "harbor"})
		if err != nil {
			t.Fatalf("%s: an agent's search: %v", when, err)
		}
		if len(result.Hits) != len(paths) || len(result.Coverage) != 1 || testUncoveredOf(result.Coverage[0]) != uncovered {
			t.Fatalf("%s: an agent's search shows %d hits over %+v", when, len(result.Hits), result.Coverage)
		}
		agents, err := tools.Agents(t.Context(), &SearchToolEnv{Session: NewId()}, &SearchAgentsToolArgs{Task: "harbor"})
		if err != nil {
			t.Fatalf("%s: the search for agents: %v", when, err)
		}
		if len(agents.Coverage) != 1 || testUncoveredOf(agents.Coverage[0]) != uncovered {
			t.Fatalf("%s: the search for agents names %d groups, complete %v, over %+v", when, len(agents.Groups), agents.Complete, agents.Coverage)
		}
	}
	expect("with the whole index", 0, "notes/ferry.md", "notes/harbor.md")

	snapshot := synced.snapshot(t)
	erased := []SearchCacheKey{}
	for _, file := range snapshot.Files() {
		if parsed, ok := indexParsePath(file.Path, false); ok && parsed.kind == indexPathSlot && Id(parsed.writerSidecarId) == writer {
			erased = append(erased, SearchCacheKey{RepoId: synced.repoId, RefId: synced.refId, Path: file.Path, Version: file.Version})
		}
	}
	if len(erased) != 1 {
		t.Fatalf("the first writer's slots are %v", erased)
	}
	keys := []*EvsErasedKey{{SlotId: synced.source.slotOf(erased[0].Path).slotId, KeyIndex: 0}}
	if err := synced.cache.cache.ApplyErasedKeys(synced.repoId, keys); err != nil {
		t.Fatal(err)
	}
	if _, err := synced.cache.cache.OpenRecord(erased[0]); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("the cache still opens the erased slot: %v", err)
	}
	expect("before the next round", 1, "notes/ferry.md")

	// the fake's ref lists the same version still; a real one lists the rewrite without what was erased
	synced.round(t)
	expect("after the next round", 0, "notes/ferry.md", "notes/harbor.md")
}

// The changes a coverage row says are not yet searchable, 0 also where nobody counted them.
func testUncoveredOf(row *SearchToolCoverage) int {
	if row.Uncovered == nil {
		return 0
	}
	return *row.Uncovered
}
