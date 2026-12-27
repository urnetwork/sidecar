//go:build !ios_extension && !sidecar_http

package sidecar

// This device's own pushes in its search and the pushes it cannot search yet (§11.14's coverage row, §16.10's coverage
// and sync rows, owner decision 450): the memory layer of committed pushes, the engine over it, the member host's reading
// of an index the ref's pin has passed, and the hint that starts a round.

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A push is searched until the index holds it: a layer holds only the pushes past the index, the newest version of each
// document, each is counted once while no index covers it, and a push the bound drops is counted no more.
func TestSearchLocalWritesHoldWhatTheIndexLacks(t *testing.T) {
	repoId, refId, otherId := evsTestId("local repo"), evsTestId("local ref"), evsTestId("other repo")
	commit := func(writes *searchLocalWrites, repo Id, version uint64, seconds int64, text string) {
		writes.commit(&searchLocalWrite{repoId: repo, refId: refId, version: version, signedTimeMs: seconds * 1000, pending: []*indexPendingDocument{
			testEngineDocument(t, "doc", 1, version, "notes/plan.md", text),
		}})
	}
	writes := newSearchLocalWrites()
	if writes.layer(repoId, refId, 0) != nil || writes.coveredCount(repoId, refId, 0, 9) != 0 {
		t.Fatal("a layer of nothing")
	}
	commit(writes, repoId, 4, 1700000000, "rollout window")
	commit(writes, repoId, 6, 1700000060, "launch window")
	commit(writes, repoId, 6, 1700000060, "launch window")
	// a push that changes no document is covered by holding nothing
	writes.commit(&searchLocalWrite{repoId: repoId, refId: refId, version: 7, signedTimeMs: 1700000070000})
	commit(writes, otherId, 4, 1700000080, "another repo")
	key := testIndexId("doc", 1)
	if layer := writes.layer(repoId, refId, 3); layer == nil || len(layer.entries) != 1 || layer.entries[key].version != 6 {
		t.Fatalf("the layer past 3: %+v", layer)
	}
	for _, c := range []struct {
		held, through uint64
		count         int
	}{{held: 3, through: 7, count: 3}, {held: 4, through: 7, count: 2}, {held: 3, through: 5, count: 1}, {held: 7, through: 9, count: 0}} {
		if got := writes.coveredCount(repoId, refId, c.held, c.through); got != c.count {
			t.Errorf("covered past %d through %d: %d, want %d", c.held, c.through, got, c.count)
		}
	}
	if writes.layer(repoId, refId, 6) != nil {
		t.Error("a layer of a push the index holds")
	}
	writes.cover(repoId, refId, 6)
	if got := writes.coveredCount(repoId, refId, 0, 9); got != 1 {
		t.Errorf("%d pushes once the index is whole at 6", got)
	}
	writes.drop(&repoId)
	if writes.coveredCount(repoId, refId, 0, 9) != 0 || writes.layer(otherId, refId, 0) == nil {
		t.Error("a drop of one repo left it, or took another's")
	}
	writes.drop(nil)
	if writes.layer(otherId, refId, 0) != nil || writes.byteCount != 0 {
		t.Errorf("a drop of every repo left %d bytes", writes.byteCount)
	}

	bounded := newSearchLocalWrites()
	commit(bounded, repoId, 1, 1700000000, "rollout window")
	bounded.settings.LocalLayerByteCount = bounded.byteCount
	commit(bounded, otherId, 1, 1700000060, "launch window")
	if bounded.layer(repoId, refId, 0) != nil || bounded.coveredCount(repoId, refId, 0, 1) != 0 || bounded.layer(otherId, refId, 0) == nil {
		t.Error("past the bound the newest push went, or the oldest stayed counted")
	}
}

// A search finds this device's own push at once, under its new words alone, and says how many pushes of others it
// cannot search yet; a drop of the cache takes the push with it.
func TestSearchEngineShowsOwnPushesAndCountsTheRest(t *testing.T) {
	world := newTestEngineWorld(t, nil,
		testEngineDocument(t, "doc", 1, 1, "notes/plan.md", "Plan\nthe rollout window"),
		testEngineDocument(t, "doc", 2, 1, "notes/other.md", "Other\nthe rollout list"),
	)
	repoId, refId := world.sync.repoId, world.sync.refId
	local := newSearchLocalWrites()
	world.engine.args.Local, world.engine.args.Dropped = local.layer, local.drop
	world.engine.args.Uncovered = func(repo Id, ref Id, heldVersion uint64) int {
		return 3 - int(heldVersion) - local.coveredCount(repo, ref, heldVersion, 3)
	}
	local.commit(&searchLocalWrite{repoId: repoId, refId: refId, version: 2, signedTimeMs: time.Now().UnixMilli(), pending: []*indexPendingDocument{
		testEngineDocument(t, "doc", 1, 2, "notes/plan.md", "Plan\nthe launch window"),
	}})
	hits, progress := world.all(t, &SearchRequest{Text: "launch"})
	if !slices.Equal(testHitPaths(hits), []string{"notes/plan.md"}) || hits[0].Version != 2 || progress.Uncovered != 1 {
		t.Fatalf("the own push: %v, %d not yet searchable", testHitPaths(hits), progress.Uncovered)
	}
	if rows := searchToolCoverageOf(&progress); len(rows) != 1 || testUncoveredOf(rows[0]) != 1 {
		t.Fatalf("the tool's coverage hides the change it cannot search: %+v", rows)
	}
	if hits, _ := world.all(t, &SearchRequest{Text: "rollout"}); !slices.Equal(testHitPaths(hits), []string{"notes/other.md"}) {
		t.Fatalf("the replaced words found %v", testHitPaths(hits))
	}
	status, err := world.engine.Status(&repoId)
	if err != nil || status == nil || status.Uncovered != 1 {
		t.Fatalf("the status: %+v, %v", status, err)
	}
	if err := world.engine.DropCache(&repoId); err != nil {
		t.Fatal(err)
	}
	if local.layer(repoId, refId, 0) != nil {
		t.Fatal("a drop of the cache left the own push")
	}
}

// A document the device knows to have changed or gone since the index's version is no hit, and one it knows nothing
// newer of is.
func TestSearchEngineHidesWhatTheDeviceKnowsChanged(t *testing.T) {
	world := newTestEngineWorld(t, nil,
		testEngineDocument(t, "doc", 1, 1, "notes/plan.md", "Plan\nthe rollout window"),
		testEngineDocument(t, "doc", 2, 1, "notes/other.md", "Other\nthe rollout list"),
	)
	world.engine.args.Newer = func(repoId Id, refId Id, heldVersion uint64) func(path string, version uint64) bool {
		return func(path string, version uint64) bool { return path == "notes/plan.md" && version < 2 }
	}
	if hits, _ := world.all(t, &SearchRequest{Text: "rollout"}); !slices.Equal(testHitPaths(hits), []string{"notes/other.md"}) {
		t.Fatalf("a changed document shows: %v", testHitPaths(hits))
	}
}

// The member host reads on an index the ref's pin has passed, counting the versions between, and hides a path it read
// newer; a cursor's ref is no longer valid once the pin moves again; and an index of another history answers nothing.
func TestMemberSearchReadsAnIndexItsPinHasPassed(t *testing.T) {
	world := newTestEngineWorld(t, nil, testEngineDocument(t, "doc", 1, 1, "notes/plan.md", "Plan\nthe rollout window"))
	repoId, refId := world.sync.repoId, world.sync.refId
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	source := &memberSearchSource{
		host: &memberSearchHost{running: newSearchTestSidecar(t, nil).sidecar, ctx: t.Context()}, evs: client, syncer: world.sync.sync,
		policy: world.policy, followed: map[[2]Id]bool{{repoId, refId}: false},
	}
	repo := &SearchScopeRepo{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Readable: true}
	follow := func() *SearchScopeRef {
		ref := &SearchScopeRef{RefId: refId, Default: true}
		if err := source.follow(repo, ref); err != nil {
			t.Fatal(err)
		}
		return ref
	}
	if ref := follow(); ref.valid != nil {
		t.Fatal("an index of a ref with no pin answers")
	}
	held := world.sync.snapshot(t).Pin()
	pin := func(version uint64, chain [32]byte) {
		if err := client.pins.Raise(&EvsPin{RepoId: repoId, RefId: refId, Version: version, Chain: chain}); err != nil {
			t.Fatal(err)
		}
	}
	pin(held.Version, held.Chain)
	level := follow()
	if level.valid == nil || !level.valid() || source.uncovered(repoId, refId, held.Version) != 0 || source.newer(repoId, refId, held.Version) != nil {
		t.Fatal("an index at its pin does not answer whole")
	}
	pin(held.Version+2, [32]byte{2})
	ahead := follow()
	if level.valid() || ahead.valid == nil || !ahead.valid() || source.uncovered(repoId, refId, held.Version) != 2 {
		t.Fatalf("an index two versions behind: %d not yet searchable", source.uncovered(repoId, refId, held.Version))
	}
	stream := &SearchScopeRef{RefId: evsTestId("stream"), indexRef: refId, Companion: true}
	if err := source.follow(repo, stream); err != nil {
		t.Fatal(err)
	}
	if stream.valid == nil || !stream.valid() {
		t.Fatal("a log's index leaves its log out while a round fetches the next version")
	}
	source.host.running.searchOf().local.commit(&searchLocalWrite{repoId: repoId, refId: refId, version: held.Version + 1})
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: refId.Bytes(), Version: held.Version + 3})
	if err != nil {
		t.Fatal(err)
	}
	client.ReceiveHint(repoId, 1, delta)
	if got := source.uncovered(repoId, refId, held.Version); got != 2 {
		t.Fatalf("with an own push and a hint, %d not yet searchable, want 2", got)
	}
	if err := client.pins.RaiseReadRecords(repoId, []*EvsReadRecord{{
		RepoId: repoId, RefId: refId, Path: "notes/plan.md", EntryVersion: 2, CommitVersion: held.Version + 2, PinVersion: held.Version + 2,
		PinChain: &[32]byte{2},
	}}); err != nil {
		t.Fatal(err)
	}
	newer := source.newer(repoId, refId, held.Version)
	if newer == nil || !newer("notes/plan.md", 1) || newer("notes/plan.md", 2) || newer("notes/other.md", 1) {
		t.Fatal("what the device read past the index is not what it knows newer")
	}

	forked := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	source.evs = forked
	if err := forked.pins.Raise(&EvsPin{RepoId: repoId, RefId: refId, Version: held.Version, Chain: [32]byte{9}}); err != nil {
		t.Fatal(err)
	}
	if ref := follow(); ref.valid != nil {
		t.Fatal("an index of another history answers")
	}
}

// Every well formed hint reaches search with its repo, a malformed one none, and an ended search hears no more.
func TestEvsHintReachesSearch(t *testing.T) {
	client := newEvsTestClient(t, nil, newEvsTestStore(t)).client
	repoId, refId := evsTestId("repo"), evsTestId("ref")
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: refId.Bytes(), Version: 7})
	if err != nil {
		t.Fatal(err)
	}
	hinted := []Id{}
	client.setSearchHint(func(repoId Id) { hinted = append(hinted, repoId) })
	client.ReceiveHint(repoId, 1, delta)
	client.ReceiveHint(repoId, 2, []byte{0xff})
	client.setSearchHint(nil)
	client.ReceiveHint(repoId, 3, delta)
	if !slices.Equal(hinted, []Id{repoId}) {
		t.Fatalf("hinted %v", hinted)
	}
}

// The index writer hands its own search the entries a push carries, once evs has taken it and at the version it took it
// at, and hands over nothing for a push left unindexed.
func TestIndexWriterHandsACommittedPushToSearch(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.test.client.SetFormat2Source(func() bool { return true })
	committed := []*searchLocalWrite{}
	index := testIndexWriterOn(t, writer, testNewIndexRef())
	index.args.committed = func(write *searchLocalWrite) { committed = append(committed, write) }
	plan := writer.plan(t, false, &EvsPathWrite{Path: "notes/harbor.txt", Content: bytes.NewReader([]byte("a note about the harbor lights\n"))})
	if len(committed) != 0 || len(plan.committed) != 1 {
		t.Fatalf("%d pushes handed over before any commit, %d to hand over", len(committed), len(plan.committed))
	}
	plan.committed[0](9)
	if len(committed) != 1 || committed[0].version != 9 || committed[0].refId != plan.RefId || committed[0].signedTimeMs != plan.SignedTimeMs || len(committed[0].pending) != 1 {
		t.Fatalf("handed over %+v", committed)
	}
	writer.test.client.SetFormat2Source(func() bool { return false })
	if plan := writer.plan(t, false, &EvsPathWrite{Path: "notes/ferry.txt", Content: bytes.NewReader([]byte("the ferry leaves at noon\n"))}); len(plan.committed) != 0 {
		t.Fatal("a push left unindexed is handed to search")
	}

	// the sender's half: what a hook adds to a plan runs once, with the version the push took
	versions := []uint64{}
	writer.test.client.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
		plan.committed = append(plan.committed, func(version uint64) { versions = append(versions, version) })
		return nil
	})
	result, err := writer.write(t, "notes/sent.txt", []byte("sent words\n"))
	if err != nil {
		t.Fatal(err)
	}
	if head, _ := writer.world.head(); !slices.Equal(versions, []uint64{head}) || result == nil {
		t.Fatalf("the push committed at %d told its plan %v", head, versions)
	}
}
