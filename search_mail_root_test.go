//go:build !ios_extension && !sidecar_http && !js

// Check which mail indexes can serve a search as replicas rebuild and switch between formats.
package sidecar

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Follow the same signed fixture and sealed cache from a cold in-memory sync ref under its actual verified class.
func testFollowMailRoot(t *testing.T, world *testEngineWorld, group bool) {
	t.Helper()
	repo := world.scope.repos[0]
	repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	if group {
		repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	}
	repo.GroupInbox = group
	w := world.sync
	w.sync.Unfollow(w.repoId, w.refId)
	if err := w.sync.Follow(&searchSyncRefArgs{repoId: w.repoId, refId: w.refId, repoKind: repo.Kind, groupInbox: group, source: w.source, mayErase: func(Id, int64) bool { return true }}); err != nil {
		t.Fatal(err)
	}
}

// The real writer's head plan with the mail class supplied. Commit and sync it through the same fixture as i1.
func testPushMailRoot(t *testing.T, world *testEngineWorld, pending ...*indexPendingDocument) {
	t.Helper()
	writer := evsTestId("writer")
	head := world.sync.head
	view := head.view(t, writer)
	view.repoKind = world.scope.repos[0].Kind
	view.groupInbox = world.scope.repos[0].GroupInbox
	plan, err := indexPlanHead(t.Context(), &indexHeadPlanArgs{view: view, root: view.writeRoot(), writer: writer, signedTimeMs: head.at.UnixMilli(), tables: testHeadTables, pending: pending, mayMerge: true})
	if err != nil || plan.mergeFirst || plan.mergeInPush {
		t.Fatalf("current-root plan: %v", err)
	}
	if _, err = head.commit(t, writer, plan, view); err != nil {
		t.Fatal(err)
	}
	world.sync.round(t)
}

// A legacy cache that really matched a secret is ineligible even before the next sync. A sync of a legacy-only
// listing must not fetch its postings. After a fresh write the two roots coexist, but only i2 is searchable (QD-2016).
func TestSearchMailRootRejectsLegacyBeforeMatching(t *testing.T) {
	for _, group := range []bool{false, true} {
		const legacy = "legacysecret"
		world := newTestEngineWorld(t, nil, testMailSearchDocument(t, 1, 202611, 1, "old", legacy))
		if hits, _ := world.all(t, &SearchRequest{Text: legacy}); len(hits) != 1 {
			t.Fatal("the ordinary i1 control did not match")
		}
		writer := evsTestId("writer")
		view := world.sync.head.view(t, writer)
		old := view.writeRoot().newestBucket().writer(writer).slots[0]
		plain, err := view.store.Read(t.Context(), old.file)
		if err != nil {
			t.Fatal(err)
		}
		renamed := old.path
		renamed.rootNumber = indexMailRootNumber
		if _, err := indexValidateFile(renamed, indexBytesFrames(plain), old.file.contentSha256[:], view.settings); !isIndexMalformed(err) {
			t.Fatalf("an old file renamed under the current root was accepted: %v", err)
		}
		testFollowMailRoot(t, world, group)
		fetches := len(world.sync.source.fetched())
		for _, syncFirst := range []bool{false, true} {
			if syncFirst {
				world.sync.round(t)
			}
			if snap, err := world.sync.sync.Snapshot(world.sync.repoId, world.sync.refId); snap != nil || !errors.Is(err, ErrSidecarStoreAbsent) {
				t.Fatalf("a legacy-only snapshot was available: %v", err)
			}
			if hits, _ := world.all(t, &SearchRequest{Text: legacy}); len(hits) != 0 {
				t.Fatal("a legacy-only local match escaped")
			}
			corpus := newSearchEngineRemoteCorpus(world.engine, nil)
			served, rows, err := corpus.Open(t.Context(), &searchRemoteQuery{text: legacy}, []searchRemoteRefAsk{{repoId: world.sync.repoId}})
			if err != nil {
				t.Fatal(err)
			}
			served.Close()
			if len(rows) != 1 || rows[0].served != protocol.SearchServed_REFUSED_ALL_ABSENT {
				t.Fatal("the serving indexer opened legacy postings")
			}
		}
		if len(world.sync.source.fetched()) != fetches {
			t.Fatal("an obsolete posting was fetched")
		}
		testPushMailRoot(t, world, testMailSearchDocument(t, 2, 202611, 2, "Lisbon", "ordinary"))
		testFollowMailRoot(t, world, group)
		snap := world.sync.snapshot(t)
		if snap.manifest.Root != indexNewPaths(false, indexMailRootNumber).root {
			t.Fatal("wrong root after reload")
		}
		for _, row := range []struct {
			text  string
			count int
		}{{text: legacy}, {text: "Lisbon", count: 1}} {
			if hits, _ := world.all(t, &SearchRequest{Text: row.text}); len(hits) != row.count {
				t.Fatal("mixed-root local match")
			}
			if got := testRemoteCorpusLocators(t, world, &searchRemoteQuery{text: row.text}); len(got) != row.count {
				t.Fatal("mixed-root served match")
			}
		}
	}
}

// A signed off setting remains effective on a new root. A newer admin choice can re-enable it without copying data.
func TestSearchMailRootInheritsLegacyOff(t *testing.T) {
	old := &indexViewRoot{number: indexRootNumber, paths: indexNewPaths(false, indexRootNumber), settings: &protocol.IndexSettings{Off: true}, settingsFile: &indexFileVersion{commitVersion: 4}}
	view := &indexView{repoKind: protocol.RepoKind_REPO_KIND_MAILBOX, roots: []*indexViewRoot{old}}
	current := view.writeRoot()
	if !current.off() || current.number != indexMailRootNumber || current.paths.root == old.paths.root {
		t.Fatal("migration dropped the off setting")
	}
	view.roots = append(view.roots, &indexViewRoot{number: indexMailRootNumber, paths: current.paths, settings: &protocol.IndexSettings{}, settingsFile: &indexFileVersion{commitVersion: 5}})
	if view.writeRoot().off() {
		t.Fatal("a later admin setting was ignored")
	}
	header := current.newFileHeader(indexFileBucketShard, testHeadTables)
	if header.Extractor != indexMailExtractorId || old.newFileHeader(indexFileBucketShard, testHeadTables).Extractor != indexExtractorId {
		t.Fatal("a shard used the wrong extractor")
	}
}

// The source handed to the indexer and the person's mail and code reads remain independent.
func TestSearchMailMaskPreservesAuthorizedReads(t *testing.T) {
	world := newMailClientTestWorld(t)
	mailbox := world.enable()
	clock := &mailTestClock{now: time.UnixMilli(int64(testMailIngestReceiveMillis)).Add(time.Minute)}
	world.client.clock = clock
	world.client.stateLock.Lock()
	world.client.partsOverride = &mailCodesTestParts{mailClientTestParts: &mailClientTestParts{world: world}, vaultStore: newMailVaultTestStore(), authority: newMailVaultTestAuthority(world.device, world.member), clock: clock}
	world.client.stateLock.Unlock()
	message := testMailIngestMessage("Verification code 482913", "Your code is 482913. Lisbon.")
	indexExtractMail([]byte(MailMessagePath(202611, testMailId(1))), message, DefaultIndexFormatSettings())
	world.ingest.depositMessage(message)
	world.ingestAll(mailbox)
	codes, err := world.client.OneTimeCodes(t.Context(), time.UnixMilli(int64(testMailIngestReceiveMillis)))
	if err != nil || len(codes) != 1 || codes[0].Code != "482913" {
		t.Fatalf("the authorized code view lost its code: %v", err)
	}
	read, err := world.client.Read(t.Context(), &MailReadArgs{Month: codes[0].Month, Id: codes[0].MessageId})
	if err != nil || !strings.Contains(read.Text, "482913") {
		t.Fatalf("the authorized message read lost its code: %v", err)
	}
}

// Rebuild using the authorized builder and actual MIME path while a writer's legacy slot is still present. A
// settings change during migration belongs to both roots. Erasures share the repo's original erasure set.
func TestSearchMailRootRebuildBesideLegacy(t *testing.T) {
	world := testNewBackfillWorld(false)
	writer := evsTestId("writer")
	world.carry(t, writer, world.row(1, false))
	world.repoKind = protocol.RepoKind_REPO_KIND_MAILBOX
	path := MailMessagePath(202611, testMailId(1))
	world.commit(t, writer, testInRefPush, testContentChange{path: path, content: []byte("Subject: Verification code 482913\r\n\r\nYour code is 482913. Lisbon.")})
	admin := evsTestId("eraser")
	change := func(off bool) {
		t.Helper()
		rows, err := indexApplySettings(t.Context(), world.settingsArgs(world.index.store(admin)), func(current *protocol.IndexSettings) *protocol.IndexSettings {
			return &protocol.IndexSettings{Off: off, WindowDays: 30}
		})
		if err != nil || len(rows) != 2 {
			t.Fatalf("settings across both roots: %v", err)
		}
	}
	change(false)
	builder := world.builderOf(t, evsTestId("builder"))
	outcome, err := builder.Build(t.Context())
	if err != nil || outcome.committed == nil || outcome.skipped != indexBuildNotSkipped {
		t.Fatalf("mail rebuild: %v", err)
	}
	view := world.view(t)
	root := view.writeRoot()
	if view.root(indexRootNumber) == nil || root.number != indexMailRootNumber || root.settings.GetWindowDays() != 30 || len(root.buckets) != 1 ||
		!testShardsHold(t, view, root.buckets[0].shards, world.key(t, path, 0)) {
		t.Fatal("the rebuild did not preserve both roots, the mailbox window and the current message")
	}
	change(true)
	outcome, err = builder.Build(t.Context())
	if err != nil || outcome.skipped != indexBuildSkipOff {
		t.Fatalf("a disabled index rebuilt: %v", err)
	}
}
