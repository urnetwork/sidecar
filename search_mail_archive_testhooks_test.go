//go:build sidecar_testhooks && !ios_extension && !js

// Check the archive’s document keys and dates, including the empty batch.
package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Every historical message has a distinct key and the real subject and month.
func TestSearchMailArchiveRows(t *testing.T) {
	first := time.Date(2024, time.February, 29, 23, 30, 0, 0, time.UTC)
	clock := &testTextCheckClock{now: first.Add(90 * 24 * time.Hour)}
	world, err := NewSearchTestWorld(&SearchTestWorldArgs{RepoId: NewId(), RefId: NewId(), Clock: clock, Kind: protocol.RepoKind_REPO_KIND_MAILBOX})
	if err != nil {
		t.Fatal(err)
	}
	batch := &SearchTestMailBatch{
		First: first, Interval: time.Minute, Count: 100,
		Message: []byte("From: sender@example.test\r\nTo: cleo@example.test\r\nSubject: Archive subject\r\n\r\nArchive content.\r\n"),
	}
	rows, err := world.mailShards(t.Context(), []*SearchTestMailBatch{batch})
	if err != nil || len(rows) != batch.Count {
		t.Fatalf("prepare mail archive: got %d rows, %v", len(rows), err)
	}
	seen := map[[16]byte]bool{}
	for i, row := range rows {
		at := first.Add(time.Duration(i) * time.Minute)
		month, _, valid := ParseMailMessagePath(row.row.locator)
		if !valid || month != MailYearMonthOf(uint64(at.UnixMilli())) || row.timeSeconds != uint64(at.Unix()) {
			t.Fatalf("invalid path or receive time for mail %d", i)
		}
		key, err := world.DocKey(row.row.locator)
		if err != nil || row.key != key || seen[key] {
			t.Fatalf("invalid or repeated doc key for mail %d: %v", i, err)
		}
		seen[key] = true
		if row.row.docKind != IndexDocMail || row.row.fields[indexFieldSubject] != "Archive subject" || len(row.keys) == 0 {
			t.Fatalf("mail %d lost its kind, subject or index keys", i)
		}
	}
	partition := &SearchTestPartition{All: true, RolledThroughDay: SearchTestBucketStartDay(first), ShardDocumentCount: 20}
	root, err := searchTestArchiveRoot(world.kind, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.commitShards(t.Context(), world.ref.store(NewId()), clock.Now(), partition, rows, root); err != nil {
		t.Fatal(err)
	}
	if world.AllByteCount() <= 0 {
		t.Fatal("missing signed archive")
	}
	live, err := world.LiveDocKeys(t.Context())
	if err != nil || len(live) != batch.Count {
		t.Fatalf("active mail index returned %d documents: %v", len(live), err)
	}
	for key := range seen {
		if live[key] != 1 {
			t.Fatal("archive lost a signed message version")
		}
	}
	for _, file := range world.Files() {
		path, ok := indexParsePath(file.Path, false)
		if !ok || path.rootNumber != 2 {
			t.Fatalf("historical mail escaped the current root: %s", file.Path)
		}
	}
}

// An archive goes into a mailbox whose index a device built whole, and that index still needs no build.
func TestSearchMailArchiveOverAWholeBuild(t *testing.T) {
	world := newMailIndexTestWorld(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	ctx := t.Context()
	repo := world.writer.repo
	world.writer.test.client.settings.MaxFormat = EvsRepoFormat1
	world.deposit(testMailIngestMessage("New ledger", "turnips counted in the spring"))
	if pass := world.ingest(); pass.Ingested != 1 {
		t.Fatalf("pass %+v", pass)
	}
	world.writer.test.client.settings.MaxFormat = EvsRepoFormat2
	if built, err := MailIndexBuildOnce(ctx, &MailIndexBuildArgs{Repo: repo}); err != nil || built == nil || built.EntryCount != 1 {
		t.Fatalf("built %+v, %v", built, err)
	}
	at := world.writer.test.clock.Now().Add(-90 * 24 * time.Hour)
	if err := WriteSearchTestEvsMailArchive(ctx, repo, SearchTestBucketStartDay(at), []*SearchTestMailBatch{
		{First: at, Interval: time.Minute, Count: 1, Message: testMailIngestMessage("Old ledger", "carrots counted in the winter")},
	}); err != nil {
		t.Fatalf("the archive over a whole build: %v", err)
	}
	if shards := world.view().writeRoot().allShards; len(shards) != 1 {
		t.Fatalf("the index holds %d shards of older mail", len(shards))
	}
	if built, err := MailIndexBuildOnce(ctx, &MailIndexBuildArgs{Repo: repo}); err != nil || built != nil {
		t.Fatalf("built again over the archive: %+v, %v", built, err)
	}
}

// Check the typed archive route before accepting a fixture's rows.
func TestSearchMailArchiveScope(t *testing.T) {
	for _, tc := range []struct {
		kind       protocol.RepoKind
		groupInbox bool
		mail       bool
		number     uint32
	}{
		{kind: protocol.RepoKind_REPO_KIND_MAILBOX, mail: true, number: 2},
		{kind: protocol.RepoKind_REPO_KIND_GENERAL, groupInbox: true, mail: true, number: 2},
		{kind: protocol.RepoKind_REPO_KIND_GENERAL, number: 1},
	} {
		root, err := searchTestArchiveRoot(tc.kind, tc.groupInbox, tc.mail)
		if err != nil || root.number != tc.number || root.newFileHeader(indexFileAllShard, indexLinkedTables()).Extractor != tc.number {
			t.Fatalf("wrong fixture root or extractor for %+v: %v", tc, err)
		}
		if other, err := searchTestArchiveRoot(tc.kind, tc.groupInbox, !tc.mail); err == nil || other != nil {
			t.Fatalf("accepted the wrong archive kind for %+v", tc)
		}
	}
}

// A missing day of mail must fail the load fixture.
func TestSearchMailArchiveRefusesEmptyBatch(t *testing.T) {
	if err := WriteSearchTestEvsMailArchive(t.Context(), nil, 0, nil); err == nil {
		t.Fatal("accepted an empty archive")
	}
	world := &SearchTestWorld{}
	if _, err := world.mailShards(t.Context(), []*SearchTestMailBatch{{First: time.Now(), Interval: time.Minute}}); err == nil {
		t.Fatal("accepted an empty batch")
	}
}
