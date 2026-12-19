//go:build sidecar_testhooks && !ios_extension && !js

// Check the archive’s document keys and dates, including the empty batch.
package sidecar

import (
	"testing"
	"time"
)

// Every historical message has a distinct key and the real subject and month.
func TestSearchMailArchiveRows(t *testing.T) {
	first := time.Date(2024, time.February, 29, 23, 30, 0, 0, time.UTC)
	clock := &testTextCheckClock{now: first.Add(90 * 24 * time.Hour)}
	world, err := NewSearchTestWorld(&SearchTestWorldArgs{RepoId: NewId(), RefId: NewId(), Clock: clock})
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
	if err := world.commitShards(t.Context(), world.ref.store(NewId()), clock.Now(), partition, rows); err != nil {
		t.Fatal(err)
	}
	if world.AllByteCount() <= 0 {
		t.Fatal("missing signed archive")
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
