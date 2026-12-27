//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Two separately filed, signed session parts. The first also has a
// second header location with no body listing.
type testPinFetchStreams struct {
	testInlineStreams
	onSlot func() (*RecordSlot, error)
	onBody func(int, []byte) (*Blob, error)
	bodies []*Blob
	slots  int
}

func (self *testPinFetchStreams) ReadStream(ctx context.Context, logId, writer Id, after uint64) ([]*RecordStreamVersion, error) {
	pushes, err := self.testInlineStreams.ReadStream(ctx, logId, writer, after)
	if err == nil {
		pushes[0].Bodies = []*RecordStreamBodyFile{
			{Path: "s/0/0/1", PaddedByteCount: 4096},
			{Path: "s/0/0/2", PaddedByteCount: 4096},
		}
	}
	return pushes, err
}

func (self *testPinFetchStreams) ReadSlot(ctx context.Context, logId, slotId Id) (*RecordSlot, error) {
	self.slots++
	if self.onSlot != nil {
		return self.onSlot()
	}
	return &self.slot, nil
}

func (self *testPinFetchStreams) ReadBody(ctx context.Context, logId, writer Id, version uint64, path string) (*Blob, error) {
	index := slices.Index([]string{"s/0/0/1", "s/0/0/2"}, path)
	if index < 0 || version != 1 || writer != self.world.writerId || logId != self.world.auth.logId {
		return nil, ErrRecordStreamsUnavailable
	}
	data := self.notes[index].BodyBytes()
	var body *Blob
	var err error
	if self.onBody == nil {
		body = BlobOf(data)
	} else {
		body, err = self.onBody(index, data)
	}
	self.bodies = append(self.bodies, body)
	return body, err
}

func testPinFetch(t *testing.T, mode StorageMode) (*Sidecar, *SidecarRecord, *testPinFetchStreams) {
	t.Helper()
	world := newTestRecordBodyWorld()
	host, reader, _ := testPinSession(t, world.auth.logId)
	t.Cleanup(host.Close)
	host.storeTracker().inUse.Mode = mode
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	streams := &testPinFetchStreams{testInlineStreams: testInlineStreams{
		world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)}, slot: RecordSlot{SlotId: NewEvsSlotId()},
	}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for _, part := range []string{"first session part", "second session part"} {
		data := []byte(part)
		sum := sha256.Sum256(data)
		input := testRecordNoteArgs(world.auth.logId, "")
		input.Kind = RecordKindSessionBlob
		input.Body = &protocol.SessionBlobBody{PartSha256: sum[:], Count: 1, Content: data}
		entry, err := RecordSeal(env, input)
		if err != nil || !entry.BodyApart || len(entry.BodyBytes()) == 0 {
			t.Fatalf("missing filed session body: %v", err)
		}
		streams.notes = append(streams.notes, entry)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record.Bind(streams, func() RecordAuthView { return world.auth })
	return host, record, streams
}

func testPinFetchRows(t *testing.T, reader *RecordReader, streams *testPinFetchStreams, count int, complete bool) {
	t.Helper()
	logId := streams.world.auth.logId
	rows := reader.Entries(logId)
	if len(rows) != 2 || len(rows[0].Copies) != 2 || reader.readLog(logId).complete != complete {
		t.Fatalf("wrong listing or completeness with %d fetched", count)
	}
	for i, entry := range rows {
		if entry.EntryId != streams.notes[i].EntryId || entry.Copies[0].BodyVersion != 1 ||
			!bytes.Equal(entry.SignedBytes, streams.notes[i].Signed) {
			t.Fatalf("changed header or missing listing %d", i)
		}
		if i < count {
			body := &protocol.SessionBlobBody{}
			if entry.State != RecordEntryLive || entry.BodyInvalid || proto.Unmarshal(entry.BodyBytes(), body) != nil || len(body.GetContent()) == 0 {
				t.Fatalf("missing previously fetched body %d", i)
			}
		} else if entry.State != RecordEntryDeferred || entry.BodyInvalid || entry.BodySource() != nil ||
			entry.CommittedSource() != nil || len(entry.Salt) != 0 {
			t.Fatalf("published a refused body %d", i)
		}
	}
	for _, body := range streams.bodies {
		if body != nil && !body.closed.Load() {
			t.Fatal("fetched source remained open")
		}
	}
}

// A callback may retire the host and reenter the same log. No admission
// or wait for that log may survive into a rejected call.
func testPinFetchStop(t *testing.T, host *Sidecar, reader *RecordReader, logId Id) {
	t.Helper()
	if !reader.stateLock.TryLock() {
		t.Fatal("callback under reader lock")
	}
	reader.stateLock.Unlock()
	host.Close()
	host.closeRecordPinSession()
	if n, err := reader.FetchBodies(t.Context(), logId, nil); err != ErrSidecarClosed || n != 0 {
		t.Fatalf("retired fetch reentered: %d, %v", n, err)
	}
}

// Mirror admission follows the pin commit. A stopped mirror cannot
// complete Sync or run a single observer. Earlier rows and pins stand.
func TestRecordPinFetchMirror(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		for _, stop := range []string{"mirror true", "mirror false", "second body"} {
			host, record, streams := testPinFetch(t, mode)
			reader, logId := record.Reader(), streams.world.auth.logId
			hooks, mirrors := 0, 0
			reader.addSyncHook(func(context.Context, Id) { hooks++ })
			record.SetFetchEveryBody(func(id Id) bool {
				mirrors++
				if id != logId || reader.readLog(id).complete {
					t.Fatal("mirror after completeness or on another log")
				}
				if stop != "second body" {
					testPinFetchStop(t, host, reader, logId)
				}
				return stop != "mirror false"
			})
			streams.onBody = func(index int, data []byte) (*Blob, error) {
				if index == 1 {
					testPinFetchStop(t, host, reader, logId)
				}
				return BlobOf(data), nil
			}
			if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed || mirrors != 1 || hooks != 0 {
				t.Fatalf("%s %s: %v, mirrors %d, hooks %d", mode, stop, err, mirrors, hooks)
			}
			pins, err := readRecordPins(reader.chain, logId)
			if err != nil || pins.streamVersions[reader.sidecarId] != 1 || pins.writerHeads[reader.sidecarId].Seq != 2 {
				t.Fatalf("lost durable pins: %v", err)
			}
			if stop == "second body" {
				testPinFetchRows(t, reader, streams, 1, false)
			} else {
				if streams.slots != 0 || len(streams.bodies) != 0 {
					t.Fatal("retired predicate reached fetch")
				}
				testPinFetchRows(t, reader, streams, 0, false)
			}
		}
	}
}

// A real slot or body failure wins over retirement. Cancellation also
// survives. A refusal before the second publication keeps the first.
func TestRecordPinFetchCallbacks(t *testing.T) {
	for _, stop := range []string{"select", "slot", "slot error", "second body", "read error", "cancel", "alarm"} {
		host, record, streams := testPinFetch(t, StorageModeNetwork)
		reader, logId := record.Reader(), streams.world.auth.logId
		if err := reader.Sync(t.Context(), logId); err != nil {
			t.Fatal(err)
		}
		testPinFetchRows(t, reader, streams, 0, true)
		log := reader.readLog(logId)
		before := log.searchRevision
		ctx, cancel := context.WithCancel(t.Context())
		closed := false
		retire := func() {
			closed = true
			testPinFetchStop(t, host, reader, logId)
		}
		fault := errors.New("binding read failed")
		want, count := ErrSidecarClosed, 1
		switch stop {
		case "select", "slot", "slot error":
			count = 0
		}
		switch stop {
		case "slot error", "read error":
			want = fault
		case "cancel":
			want = context.Canceled
		}
		streams.onSlot = func() (*RecordSlot, error) {
			switch stop {
			case "slot":
				retire()
				return &RecordSlot{SlotId: streams.slot.SlotId}, nil
			case "slot error":
				retire()
				return nil, fault
			}
			return &streams.slot, nil
		}
		reader.alarm = func(alarm *RecordAlarm) {
			if alarm.Reason != SidecarRecordAlarmBadEntry || stop != "alarm" {
				t.Fatalf("unexpected alarm: %v", alarm)
			}
			retire()
		}
		streams.onBody = func(index int, data []byte) (*Blob, error) {
			if index == 1 {
				switch stop {
				case "read error":
					retire()
					return BlobOf(data), fault
				case "cancel":
					cancel()
					retire()
				case "alarm":
					return BlobOf([]byte("bad")), nil
				default:
					retire()
				}
			}
			return BlobOf(data), nil
		}
		n, err := reader.FetchBodies(ctx, logId, func(entry *RecordReadEntry) bool {
			if stop == "select" {
				retire()
				return false
			}
			return true
		})
		cancel()
		if !closed || n != count || err != want || log.searchRevision != before+uint64(count) {
			t.Fatalf("%s: retired %t, fetched %d with %v, want %d with %v", stop, closed, n, err, count, want)
		}
		testPinFetchRows(t, reader, streams, count, true)
	}
}

// A pass over bodies filed apart is shown each one under its entry's id, here as on
// a device with no pin session, and the reader keeps none (DESIGN-COMPUTE 37.9:
// a phone rewrites the history its reader never fetched).
func TestRecordPinFetchVisit(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeNetwork)
	reader, logId := record.Reader(), streams.world.auth.logId
	if reader.pinSession == nil || host.records.pinSession != reader.pinSession {
		t.Fatal("the reader is not the enrolled one")
	}
	if err := reader.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	wants := map[Id]bool{}
	for _, entry := range streams.notes {
		wants[entry.EntryId] = true
	}
	shown := map[Id]string{}
	if err := reader.visitBodies(t.Context(), logId, 1, wants, func(entryId Id, body []byte) error {
		part := &protocol.SessionBlobBody{}
		if err := proto.Unmarshal(body, part); err != nil {
			return err
		}
		shown[entryId] = string(part.GetContent())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"first session part", "second session part"} {
		if got := shown[streams.notes[i].EntryId]; len(shown) != 2 || got != want {
			t.Errorf("entry %d of %d is shown %q, want %q", i, len(shown), got, want)
		}
	}
	testPinFetchRows(t, reader, streams, 0, true)
}

// The encrypted source may invoke binding code on Close, after the
// plaintext has already spilled. Observe that boundary directly.
type testPinFetchSourceStore struct {
	SidecarStore
	close func()
	fault error
}

func (self *testPinFetchSourceStore) Remove(name string) error {
	if err := self.SidecarStore.Remove(name); err != nil {
		return err
	}
	self.close()
	return self.fault
}

func TestRecordPinFetchClose(t *testing.T) {
	for _, stop := range []string{"retire", "cancel", "failure", "panic"} {
		testPinFetchClose(t, stop)
	}
}

func testPinFetchClose(t *testing.T, stop string) {
	t.Helper()
	host, record, streams := testPinFetch(t, StorageModeIsland)
	reader, logId := record.Reader(), streams.world.auth.logId
	if err := reader.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	settings := *reader.settings
	settings.ReadBodyByteCount = 1
	reader.settings = &settings
	scratch := scratchStoreOf(reader.store)
	check := func(want int) {
		t.Helper()
		files, err := scratch.List(blobDirectory)
		if err != nil || len(files) != want {
			t.Fatalf("scratch contains %d files, want %d: %v", len(files), want, err)
		}
	}
	check(0)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fault := errors.New("source release failed")
	var selected *RecordReadEntry
	calls := 0
	streams.onBody = func(index int, data []byte) (*Blob, error) {
		body, err := CopyToBlob(scratch, NewBlobBudget(0), bytes.NewReader(data), -1)
		if err != nil || !body.stored || body.chunkCount != 1 {
			t.Fatalf("missing scratch source: %v", err)
		}
		store := &testPinFetchSourceStore{SidecarStore: body.store, close: func() {
			calls++
			check(1) // Only the just-opened plaintext remains.
			if selected == nil || selected.BodySource() != nil || selected.CommittedSource() != nil {
				t.Fatal("selector observed unpublished bytes")
			}
			switch stop {
			case "retire":
				testPinFetchStop(t, host, reader, logId)
			case "cancel":
				cancel()
			case "panic":
				panic(fault)
			}
		}}
		if stop == "failure" {
			store.fault = fault
		}
		body.store = store
		return body, nil
	}
	func() {
		if stop == "panic" {
			defer func() {
				if recover() != fault {
					t.Fatal("source panic did not reach the caller")
				}
			}()
		}
		n, err := reader.FetchBodies(ctx, logId, func(entry *RecordReadEntry) bool {
			selected = entry
			return true
		})
		want := ErrSidecarClosed
		switch stop {
		case "failure":
			want = fault
		case "cancel":
			want = context.Canceled
		}
		if n != 0 || !errors.Is(err, want) {
			t.Fatalf("%s on close: %d, %v", stop, n, err)
		}
	}()
	if calls != 1 || selected == nil || selected.BodySource() != nil || selected.CommittedSource() != nil {
		t.Fatalf("%s: %d source closes or unpublished body visible", stop, calls)
	}
	check(0)
	testPinFetchRows(t, reader, streams, 0, true)
}

// Publication is final before the ordered callbacks. A hook closing
// the host cannot remove earlier payloads or change the sync result.
func TestRecordPinFetchCommitted(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeIsland)
	reader, logId := record.Reader(), streams.world.auth.logId
	var events []string
	record.SetFetchEveryBody(func(Id) bool {
		events = append(events, "mirror")
		return true
	})
	reader.addSyncHook(func(context.Context, Id) {
		testPinFetchRows(t, reader, streams, 2, true)
		events = append(events, "first")
		testPinFetchStop(t, host, reader, logId)
	})
	reader.addSyncHook(func(context.Context, Id) { events = append(events, "last") })
	if err := reader.Sync(t.Context(), logId); err != nil || !slices.Equal(events, []string{"mirror", "first", "last"}) {
		t.Fatalf("committed observer order %v: %v", events, err)
	}
	testPinFetchRows(t, reader, streams, 2, true)
	if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed || len(streams.bodies) != 2 {
		t.Fatalf("another sync ran after retirement: %v", err)
	}
}

// A run open reaches the same deferred fetch. The host can finish its
// pin drain while ReadBody is outstanding, before any body publication.
func TestRecordPinFetchConcurrent(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeNetwork)
	reader, logId := record.Reader(), streams.world.auth.logId
	started, resume := make(chan struct{}), make(chan struct{})
	streams.onBody = func(index int, data []byte) (*Blob, error) {
		if index != 0 {
			return nil, errors.New("read past the stopped body")
		}
		close(started)
		<-resume
		return BlobOf(data), nil
	}
	result := make(chan error, 1)
	go func() {
		run := Id(bytes.Repeat([]byte{0x77}, 16))
		view, err := record.SessionReader().Open(t.Context(), logId, run)
		if view != nil {
			err = errors.New("published a view from a retired body")
		}
		result <- err
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("open missed its body read: %v", err)
	}
	host.Close()
	host.closeRecordPinSession()
	close(resume)
	if err := <-result; err != ErrSidecarClosed || len(streams.bodies) != 1 {
		t.Fatalf("late body result: %v", err)
	}
	testPinFetchRows(t, reader, streams, 0, true)
}

// An independent reader has no enrollment. These test streams accept
// an already-ended request. Its existing binding decides that outcome.
func TestRecordPinFetchStandalone(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeIsland)
	logId := streams.world.auth.logId
	testPinFetchStop(t, host, record.Reader(), logId)
	reader := NewRecordReader(&RecordReaderArgs{
		SidecarId: streams.world.writerId, Store: evsTestDiskStore(t),
		Streams: func() RecordStreams { return streams },
		Auth:    func() RecordAuthView { return streams.world.auth },
	})
	if err := reader.Sync(t.Context(), logId); err != nil || reader.pinSession != nil {
		t.Fatalf("standalone sync or admission: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if n, err := reader.FetchBodies(ctx, logId, nil); err != nil || n != 2 {
		t.Fatalf("standalone selector path: %d, %v", n, err)
	}
	testPinFetchRows(t, reader, streams, 2, true)
}
