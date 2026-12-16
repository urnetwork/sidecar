//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

type testPayloadStreams struct {
	testInlineStreams
	erase     bool
	cancel    context.CancelFunc
	afterRead func()
}

func (self *testPayloadStreams) ReadErasures(ctx context.Context, repoId Id, after uint64) ([]*RecordStreamErasure, error) {
	if self.afterRead != nil {
		self.afterRead()
	}
	if self.cancel != nil {
		self.cancel()
	}
	if self.erase {
		return []*RecordStreamErasure{{
			Version: 1, Keys: []*RecordSlotKey{{SlotId: self.slot.SlotId, KeyIndex: 1}},
		}}, nil
	}
	return nil, nil
}

// A session header at two locations and the run's stage-2 continuation.
func testPayloadSource(t *testing.T) (*RecordReaderArgs, *testPayloadStreams) {
	t.Helper()
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	streams := &testPayloadStreams{testInlineStreams: testInlineStreams{
		world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(store)}, slot: RecordSlot{SlotId: NewEvsSlotId()},
	}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	first := testRecordNoteArgs(world.auth.logId, "")
	first.Kind = RecordKindSessionEntry
	first.Body = &protocol.SessionEntryBody{
		NodeId: bytes.Repeat([]byte{1}, 16), Type: 1, Item: []byte("{}"),
		ItemSha256: bytes.Repeat([]byte{2}, 32), ChainSha256: bytes.Repeat([]byte{3}, 32),
	}
	second := testRecordNoteArgs(world.auth.logId, "")
	second.Kind = RecordKindContext
	second.Body = &protocol.ContextBody{Stage: 2, Project: "test", ContinuesRunId: bytes.Repeat([]byte{9}, 16)}
	for _, args := range []*RecordSealArgs{first, second} {
		entry, err := RecordSeal(env, args)
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, entry)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	return &RecordReaderArgs{
		SidecarId: world.writerId, Store: store,
		Streams: func() RecordStreams { return streams },
		Auth:    func() RecordAuthView { return world.auth },
	}, streams
}

func testPayloadGone(t *testing.T, args *RecordReaderArgs) {
	t.Helper()
	files, err := scratchStoreOf(args.Store).List("payload-")
	if err != nil || len(files) != 0 {
		t.Fatalf("payload scratch after retirement: %d files, error %v", len(files), err)
	}
}

func TestRecordPayloadGeneration(t *testing.T) {
	for _, erased := range []bool{false, true} {
		args, streams := testPayloadSource(t)
		streams.erase = erased
		logId := streams.world.auth.logId
		legacy := NewRecordReader(args)
		if err := legacy.Sync(t.Context(), logId); err != nil {
			t.Fatal(err)
		}
		want := legacy.Entries(logId)
		g, err := newRecordPayloadGeneration(t.Context(), args, logId)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.close() })
		if !g.complete || len(g.rows) != 2 || len(want) != 2 || !g.headers.stored || len(g.rows[0].entry.Copies) != 2 {
			t.Fatal("missing generation rows, copies, sealed headers or completeness")
		}
		for _, ref := range g.rows {
			if ref.entry.SignedBytes != nil || ref.entry.Body != nil || ref.entry.Sealed != nil || ref.entry.BodyBlob != nil || ref.entry.CommittedBlob != nil {
				t.Fatal("retained a detached body or signed envelope")
			}
		}
		blob := g.rows[1].committed
		if erased != (blob == nil) || (blob != nil && (!blob.stored || blob.held != 0)) {
			t.Fatal("body residency or erasure changed")
		}
		agents, continues, err := g.holdInputs()
		run := Id(bytes.Repeat([]byte{0x77}, 16))
		if err != nil || agents[run] != Id(bytes.Repeat([]byte{0x88}, 16)) || len(agents) != 1 ||
			(erased && len(continues) != 0) || (!erased && !slices.Equal(continues[run], []Id{Id(bytes.Repeat([]byte{9}, 16))})) {
			t.Fatalf("wrong hold input, erased %t, error %v", erased, err)
		}
		var got []*recordPayloadValue
		err = g.walk(t.Context(), nil, 1<<20, func(value *recordPayloadValue) (bool, error) {
			if len(got) == 0 {
				if err := g.close(); err != nil {
					t.Fatal(err)
				}
				if _, _, err := g.holdInputs(); err != ErrBlobClosed {
					t.Fatalf("retired generation admitted another lease: %v", err)
				}
			}
			got = append(got, value)
			return true, nil
		})
		if err != nil || len(got) != len(want) || g.headers != nil || (blob != nil && !blob.closed.Load()) {
			t.Fatalf("walk or deferred retirement failed, %d rows, error %v", len(got), err)
		}
		testPayloadGone(t, args)
		for i, entry := range want {
			value := got[i]
			if value.EntryId != entry.EntryId || value.Kind != entry.Kind() || value.State != entry.State ||
				!bytes.Equal(value.SignedBytes, entry.SignedBytes) || !bytes.Equal(value.Body, entry.Body) ||
				!bytes.Equal(value.Salt, entry.Salt) || !bytes.Equal(value.Sealed, entry.Sealed) {
				t.Fatalf("row %d changed after retirement", i)
			}
			clear(value.Body)
			clear(value.SignedBytes)
			again, ok := legacy.Entry(logId, entry.EntryId)
			if !ok || !bytes.Equal(again.Body, entry.Body) || !bytes.Equal(again.SignedBytes, entry.SignedBytes) {
				t.Fatal("projection shared bytes with the ordinary reader")
			}
		}
	}
}

func TestRecordPayloadGenerationFaults(t *testing.T) {
	args, streams := testPayloadSource(t)
	logId := streams.world.auth.logId
	canceled, cancel := context.WithCancel(t.Context())
	defer cancel()
	streams.cancel = cancel
	if g, err := newRecordPayloadGeneration(canceled, args, logId); g != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted staging published a generation, error %v", err)
	}
	testPayloadGone(t, args)
	if pins, err := args.Store.List(recordPinName(logId)); err != nil || len(pins) != 0 {
		t.Fatalf("interrupted staging wrote pins, error %v", err)
	}
	streams.cancel = nil
	g, err := newRecordPayloadGeneration(t.Context(), args, logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	id := streams.notes[1].EntryId
	var seen int
	visit := func(value *recordPayloadValue) (bool, error) {
		seen++
		if value.EntryId != id || len(value.Body) == 0 || !bytes.Equal(value.SignedBytes, streams.notes[1].Signed) {
			t.Fatal("wrong projected row")
		}
		return true, nil
	}
	if err := g.walk(t.Context(), &id, 1, visit); err != ErrBlobTooLarge || seen != 0 {
		t.Fatalf("limit published an incomplete row, error %v", err)
	}
	for _, blob := range []*Blob{g.headers, g.rows[1].committed} {
		original := blob.store
		fault := errors.New("scratch unavailable")
		blob.store = &testInlineStore{SidecarStore: original, fault: fault}
		if _, continues, err := g.holdInputs(); err != nil || len(continues) != 1 {
			t.Fatalf("hold inputs needed scratch, error %v", err)
		}
		if err := g.walk(t.Context(), &id, 1<<20, visit); err != fault || seen != 0 {
			t.Fatalf("scratch fault appeared as a result, error %v", err)
		}
		blob.store = original
	}
	if err := g.walk(t.Context(), &id, 1<<20, visit); err != nil || seen != 1 {
		t.Fatalf("retry read %d rows, error %v", seen, err)
	}
	if pins, err := args.Store.List(recordPinName(logId)); err != nil || len(pins) != 0 {
		t.Fatalf("private projection created a durable pin, error %v", err)
	}
	for _, tc := range []struct {
		id                 *Id
		cancel             bool
		visitorError, want error
	}{
		{},
		{cancel: true, want: context.Canceled},
		{id: &id, cancel: true, want: context.Canceled},
		{cancel: true, visitorError: ErrBlobTooLarge, want: ErrBlobTooLarge},
	} {
		ctx, stop := context.WithCancel(t.Context())
		calls := 0
		err := g.walk(ctx, tc.id, 1<<20, func(*recordPayloadValue) (bool, error) {
			calls++
			if tc.cancel {
				stop()
			}
			return false, tc.visitorError
		})
		stop()
		if calls != 1 || err != tc.want {
			t.Fatalf("early stop visited %d rows, error %v, want %v", calls, err, tc.want)
		}
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	testPayloadGone(t, args)
}

// Put a visible context just above this reader's inline threshold. It remains
// a streamed body, so the old hold rule never treated it as a continuation.
func TestRecordPayloadGenerationStream(t *testing.T) {
	args, streams := testPayloadSource(t)
	args.Settings = defaultSidecarRecordSettings()
	args.Settings.ReadBodyByteCount = 1
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	if _, continues, err := g.holdInputs(); err != nil || len(continues) != 0 {
		t.Fatalf("large context changed the hold, error %v", err)
	}
	id := streams.notes[1].EntryId
	var source BlobSource
	err = g.walk(t.Context(), &id, 1<<20, func(value *recordPayloadValue) (bool, error) {
		if value.Body != nil || value.BodyBlob == nil || value.CommittedBlob == nil {
			t.Fatal("streamed context materialized or disappeared")
		}
		source = value.BodyBlob
		if err := g.close(); err != nil {
			t.Fatal(err)
		}
		data, err := RecordStreamBytes(source)
		if err != nil || len(data) == 0 {
			t.Fatalf("active lease lost its body: %v", err)
		}
		return false, nil
	})
	if err != nil || source == nil {
		t.Fatalf("missing streamed row, error %v", err)
	}
	if _, err := RecordStreamBytes(source); err != ErrBlobClosed {
		t.Fatalf("source survived the final lease, error %v", err)
	}
	testPayloadGone(t, args)
}

// Install a newer durable pin between the snapshot's initial read and final
// comparison. The next private sync must still observe that newer pin.
func TestRecordPayloadGenerationPins(t *testing.T) {
	args, streams := testPayloadSource(t)
	logId := streams.world.auth.logId
	chain := NewRecordChainStore(args.Store, args.SidecarId)
	pins := &recordPins{streamVersions: map[Id]uint64{args.SidecarId: 2}}
	streams.afterRead = func() {
		if err := writeRecordPins(chain, logId, pins); err != nil {
			t.Fatal(err)
		}
	}
	g, err := newRecordPayloadGeneration(t.Context(), args, logId)
	if err != nil {
		t.Fatal(err)
	}
	if !g.complete || len(g.rows) != 2 {
		t.Fatal("initial projection changed with a later pin")
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	streams.afterRead = nil
	var alarms int
	args.Alarm = func(alarm *RecordAlarm) { alarms++ }
	g, err = newRecordPayloadGeneration(t.Context(), args, logId)
	if err != nil {
		t.Fatal(err)
	}
	if g.complete || len(g.rows) != 0 || alarms != 1 {
		t.Fatalf("missed the durable stream rewind, %d alarms", alarms)
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	// A missing writer is reported by the final pin comparison after the
	// payloads are sealed. Cancellation there must still prevent publication.
	pins = &recordPins{writerHeads: map[Id]RecordChainHead{{9}: {Seq: 1}}}
	if err := writeRecordPins(chain, logId, pins); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	args.Alarm = func(alarm *RecordAlarm) { cancel() }
	if g, err := newRecordPayloadGeneration(ctx, args, logId); g != nil || err != context.Canceled {
		t.Fatalf("published after cancellation during pin comparison, error %v", err)
	}
	testPayloadGone(t, args)
}
