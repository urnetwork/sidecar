//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"math"
	"reflect"
	"slices"
	"testing"
)

type testRecordDisplayPages interface {
	DisplayPage(context.Context, Id, int, int) ([]*RecordDisplayEntry, int, error)
}

type testRecordPageStreams struct {
	*testPayloadUpdates
	listings int
}

func (self *testRecordPageStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.listings++
	return self.testPayloadUpdates.Streams(ctx, logId)
}

func TestRecordPagesEnrolled(t *testing.T) {
	host := &Sidecar{ctx: t.Context(), done: make(chan struct{}), settings: DefaultSidecarSettings(), log: NewNoopLogger()}
	refused := func(want error) {
		t.Helper()
		if pages, err := host.RecordPages(); pages != nil || !errors.Is(err, want) {
			t.Fatalf("page reader %T, error %v, want %v", pages, err, want)
		}
	}
	refused(ErrSidecarStoreLocked)
	args, updates := testPayloadChanges(t)
	t.Cleanup(host.closeRecordPinSession)
	disk := args.Store.(*sealedStore)
	host.instance, host.networkId = disk.instance, disk.networkId
	refused(ErrSidecarNoIdentity)
	host.identity = &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: args.SidecarId}

	// First access goes through the narrow surface. No bulk method can be
	// recovered by asserting the dynamic value back to the legacy reader.
	pages, err := host.RecordPages()
	if err != nil {
		t.Fatal(err)
	}
	display, ok := pages.(testRecordDisplayPages)
	if got := reflect.TypeOf(pages); !ok || got == nil || got.NumMethod() != 3 {
		t.Fatalf("unexpected page surface %v", got)
	}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	reader := record.Reader()
	if reader.pinSession == nil || reader.pinSession != host.records.pinSession || len(reader.logs) != 0 {
		t.Fatal("page access started a read or missed the enrollment")
	}
	tracker := host.storeTracker()
	tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &args.SidecarId}
	tracker.initialized = true
	logId := updates.world.auth.logId
	failure := &testRunEntriesStreams{err: errors.New("listing interrupted")}
	record.Bind(failure, args.Auth)
	if err := pages.Sync(t.Context(), logId); err != failure.err || failure.calls != 1 {
		t.Fatalf("failed listing ran %d times, error %v", failure.calls, err)
	}
	streams := &testRecordPageStreams{testPayloadUpdates: updates}
	record.Bind(streams, nil)
	if err := pages.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	page, total, err := pages.EntriesPage(t.Context(), logId, 0, 1)
	want := reader.Entries(logId)
	if err != nil || total != 1 || len(page) != 1 || !reflect.DeepEqual(page, want) ||
		len(page[0].Body) == 0 || !bytes.Equal(page[0].SignedBytes, updates.entries[0].Signed) || streams.listings != 1 {
		t.Fatalf("first page returned %d of %d after %d listings, error %v", len(page), total, streams.listings, err)
	}
	shown, total, err := display.DisplayPage(t.Context(), logId, 0, 1)
	if err != nil || total != 1 || len(shown) != 1 || shown[0].Header != want[0].Header ||
		shown[0].CopyCount != len(want[0].Copies) || !bytes.Equal(shown[0].Body, want[0].Body) || streams.listings != 1 {
		t.Fatalf("display read %d of %d after %d listings, error %v", len(shown), total, streams.listings, err)
	}
	shown[0].Body[0] ^= 1
	page[0].Body[0] ^= 1
	page[0].SignedBytes[0] ^= 1
	if !reflect.DeepEqual(reader.Entries(logId), want) {
		t.Fatal("page bytes changed the reader")
	}

	// A Sync via the legacy alias can fetch only the suffix. Both page
	// handles must immediately see it without another listing.
	streams.version = 2
	if err := reader.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	second, err := host.RecordPages()
	if err != nil {
		t.Fatal(err)
	}
	want = reader.Entries(logId)
	for _, source := range []RecordPageReader{pages, second} {
		page, total, err := source.EntriesPage(t.Context(), logId, 1, 2)
		if err != nil || total != 2 || len(want) != 2 || !reflect.DeepEqual(page, want[1:]) {
			t.Fatalf("suffix page returned %d of %d, error %v", len(page), total, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if page, total, err := source.EntriesPage(ctx, logId, 0, 2); err != context.Canceled || page != nil || total != 0 {
			t.Fatal("canceled page returned rows or count")
		}
	}
	if streams.listings != 2 || !slices.Equal(streams.after, []uint64{0, 1}) || reader.readLog(logId).pinIndex == nil {
		t.Fatalf("unexpected reader, pin or suffix history, listings %d, cursors %v", streams.listings, streams.after)
	}
	pins, err := readRecordPins(reader.chain, logId)
	if err != nil || pins.streamVersions[args.SidecarId] != 2 {
		t.Fatalf("shared durable pins missed the suffix: %v", err)
	}
	host.Close()
	host.closeRecordPinSession()
	if err := pages.Sync(t.Context(), logId); err != ErrSidecarClosed || streams.listings != 2 {
		t.Fatalf("retired page handle reached a stream: %v", err)
	}
	refused(ErrSidecarClosed)
}

// Change visibility or cancel after the snapshot, before the result escapes.
type testRecordDisplayContext struct {
	context.Context
	checks int
	after  func()
}

func (self *testRecordDisplayContext) Err() error {
	self.checks++
	if self.checks == 2 {
		self.after()
	}
	return self.Context.Err()
}

func TestRecordDisplayPage(t *testing.T) {
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	display := enrolledRecordPages{reader: reader}
	logId := Id{3}
	if page, total, err := display.DisplayPage(t.Context(), logId, 0, 2); err != nil || total != 0 || page != nil {
		t.Fatal("missing log returned a page")
	}
	log := reader.readLog(logId)
	streamed := BlobOf([]byte("streamed"))
	defer streamed.Close()
	log.ordered = []*RecordReadEntry{
		{EntryId: Id{2}, State: RecordEntryHidden, HiddenBy: Id{4}},
		{
			EntryId: Id{5}, Header: &StoredRecordHeader{Bytes: []byte("header")}, State: RecordEntryArchived,
			Flagged: true, Body: []byte("inner"), Sealed: []byte("wrapper"), Salt: []byte("salt"),
			SignedBytes: []byte("signed"), PushTimeMillis: 73, Skewed: true,
			Copies: []*RecordEntryCopy{{Path: "first"}, {Path: "second"}},
		},
		{EntryId: Id{5}, State: RecordEntryForked, Body: []byte{}},
		{EntryId: Id{9}, State: RecordEntryLive, BodyInvalid: true, Body: []byte("invalid")},
		{EntryId: Id{7}, State: RecordEntryLive, BodyBlob: streamed},
	}
	want := []*RecordDisplayEntry{
		{EntryId: Id{2}, State: RecordEntryHidden, HiddenBy: Id{4}},
		{EntryId: Id{5}, Header: log.ordered[1].Header, State: RecordEntryArchived, Flagged: true, PushTimeMillis: 73, Skewed: true, CopyCount: 2, Body: []byte("inner")},
		{EntryId: Id{5}, State: RecordEntryForked, Body: []byte{}},
		{EntryId: Id{9}, State: RecordEntryLive, BodyInvalid: true},
		{EntryId: Id{7}, State: RecordEntryLive},
	}
	for _, r := range []struct{ from, limit, start, end int }{
		{from: 0, limit: 0, start: 0, end: 0},
		{from: 0, limit: 1, start: 0, end: 1},
		{from: 1, limit: 3, start: 1, end: 4},
		{from: 2, limit: math.MaxInt, start: 2, end: 5},
		{from: 4, limit: 1, start: 4, end: 5},
		{from: 5, limit: 1, start: 5, end: 5},
		{from: math.MaxInt, limit: math.MaxInt, start: 5, end: 5},
	} {
		page, total, err := display.DisplayPage(t.Context(), logId, r.from, r.limit)
		if err != nil || total != len(want) || !reflect.DeepEqual(page, want[r.start:r.end]) {
			t.Fatalf("bounds %+v got %d of %d, error %v", r, len(page), total, err)
		}
	}
	for _, b := range [][2]int{{-1, 1}, {0, -1}} {
		if page, total, err := display.DisplayPage(t.Context(), logId, b[0], b[1]); err == nil || page != nil || total != 0 {
			t.Fatal("invalid display bounds returned rows or count")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	interrupted := &testRecordDisplayContext{Context: ctx, after: cancel}
	if page, total, err := display.DisplayPage(interrupted, logId, 1, 2); err != context.Canceled || page != nil || total != 0 {
		t.Fatal("canceled display returned rows or count")
	}
	erasing := &testRecordDisplayContext{Context: t.Context(), after: func() {
		if !reader.stateLock.TryLock() {
			t.Fatal("context called under the reader lock")
		}
		reader.stateLock.Unlock()
		reader.noteErased(logId, []Id{{5}}, nil)
	}}
	owned, total, err := display.DisplayPage(erasing, logId, 1, 2)
	if err != nil || total != len(want) || !reflect.DeepEqual(owned, want[1:3]) {
		t.Fatal("erasure changed an earlier page")
	}
	page, total, err := display.DisplayPage(t.Context(), logId, 1, 2)
	if err != nil || total != len(want) || len(page) != 2 || page[0].Body != nil || page[1].Body != nil ||
		!page[0].State.KeyGone() || !page[1].State.KeyGone() {
		t.Fatal("new page missed the erasure")
	}
}
