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

// Supply a suffix only. A second cold reader cannot pass by replaying the log.
type testPayloadUpdates struct {
	testRecordBodySink
	world      *testRecordBodyWorld
	version    uint64
	after      []uint64
	entries    [2]*RecordSealedEntry
	slots      [2]RecordSlot
	erase      bool
	onErasures func() error
}

func (self *testPayloadUpdates) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{{SidecarId: self.world.writerId, Version: self.version}}, nil
}

func (self *testPayloadUpdates) ReadStream(ctx context.Context, repoId, writer Id, after uint64) ([]*RecordStreamVersion, error) {
	self.after = append(self.after, after)
	if after+1 != self.version || after >= uint64(len(self.entries)) {
		return nil, ErrRecordStreamsUnavailable
	}
	path, err := RecordStreamPath(self.version)
	if err != nil {
		return nil, err
	}
	slot := self.slots[after].SlotId
	return []*RecordStreamVersion{{
		Version: self.version, SlotId: slot, AuthPin: self.world.auth.Pin(), TimeMillis: 1762387200000,
		Entries: []*RecordStreamEntry{{Path: path, Entry: BlobOf(self.entries[after].EntryBytes(&slot, 0))}},
	}}, nil
}

func (self *testPayloadUpdates) ReadSlot(ctx context.Context, repoId, slot Id) (*RecordSlot, error) {
	for i := range self.slots {
		if self.slots[i].SlotId == slot {
			return &self.slots[i], nil
		}
	}
	return nil, ErrRecordStreamsUnavailable
}

func (self *testPayloadUpdates) ReadErasures(ctx context.Context, repoId Id, after uint64) ([]*RecordStreamErasure, error) {
	if self.onErasures != nil {
		return nil, self.onErasures()
	}
	if self.erase && after == 0 {
		return []*RecordStreamErasure{{Version: 1, Keys: []*RecordSlotKey{{SlotId: self.slots[0].SlotId}}}}, nil
	}
	return nil, nil
}

func testPayloadChanges(t *testing.T) (*RecordReaderArgs, *testPayloadUpdates) {
	t.Helper()
	world := newTestRecordBodyWorld()
	streams := &testPayloadUpdates{world: world, version: 1}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	first := testRecordNoteArgs(world.auth.logId, "")
	first.Kind = RecordKindContext
	first.Body = &protocol.ContextBody{Stage: 2, Project: "first", ContinuesRunId: bytes.Repeat([]byte{9}, 16)}
	second := testRecordNoteArgs(world.auth.logId, "")
	second.Kind = RecordKindCost
	second.Body = &protocol.RunCostBody{MeteredBytes: 7}
	for i, args := range []*RecordSealArgs{first, second} {
		entry, err := RecordSeal(env, args)
		if err != nil {
			t.Fatal(err)
		}
		streams.entries[i] = entry
		streams.slots[i] = RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{entry.SlotRow(0)}}
	}
	return &RecordReaderArgs{
		Store: evsTestDiskStore(t), SidecarId: world.writerId,
		Streams: func() RecordStreams { return streams },
		Auth:    func() RecordAuthView { return world.auth },
	}, streams
}

func TestRecordPayloadGenerationRefresh(t *testing.T) {
	args, streams := testPayloadChanges(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	first, headers := g.rows[0].committed, g.headers
	streams.version = 2
	for range 2 {
		if err := g.sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !g.complete || len(g.rows) != 2 || g.rows[0].committed != first || g.headers != headers || len(g.moreHeaders) != 1 {
			t.Fatal("refresh replaced old payloads or appended a repeated row")
		}
	}
	seen := 0
	err = g.walk(t.Context(), nil, 1<<20, func(value *recordPayloadValue) (bool, error) {
		if err := g.sync(t.Context()); err != errRecordPayloadBusy {
			t.Fatalf("refresh overlapped a lease: %v", err)
		}
		if !bytes.Equal(value.SignedBytes, streams.entries[seen].Signed) || len(value.Body) == 0 {
			t.Fatalf("lost payload %d", seen)
		}
		seen++
		return true, nil
	})
	if err != nil || seen != 2 {
		t.Fatalf("read %d entries, error %v", seen, err)
	}
	if _, continues, err := g.holdInputs(); err != nil || len(continues) != 1 {
		t.Fatalf("lost continuation on refresh: %v", err)
	}
	streams.erase = true
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, continues, err := g.holdInputs(); err != nil || len(continues) != 0 || !first.closed.Load() || g.rows[0].committed != nil {
		t.Fatalf("later erasure retained an earlier body or continuation: %v", err)
	}
	if !slices.Equal(streams.after, []uint64{0, 1}) || g.reader.readLog(g.logId).pins.streamVersions[args.SidecarId] != 2 {
		t.Fatalf("incorrect suffix or private pins: %v", streams.after)
	}
	if pins, err := args.Store.List(recordPinName(g.logId)); err != nil || len(pins) != 0 {
		t.Fatalf("private refresh wrote durable pins: %v", err)
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	if err := g.wait(t.Context()); err != nil || !headers.closed.Load() {
		t.Fatalf("retirement failed: %v", err)
	}
	testPayloadGone(t, args)
}

// Interrupt refresh after the second body was staged but before publication.
// Neither the old nor the new rows may be read from an uncertain generation.
func TestRecordPayloadGenerationRetiresFailedRefresh(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		args, streams := testPayloadChanges(t)
		g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
		if err != nil {
			t.Fatal(err)
		}
		streams.version = 2
		want := errors.New("erasure listing failed")
		if shutdown {
			want = ErrBlobClosed
		}
		streams.onErasures = func() error {
			if _, _, err := g.holdInputs(); err != errRecordPayloadBusy {
				t.Fatalf("lease during refresh: %v", err)
			}
			if shutdown {
				return g.close()
			}
			return want
		}
		if err := g.sync(t.Context()); err != want {
			t.Fatalf("refresh returned %v, want %v", err, want)
		}
		if _, _, err := g.holdInputs(); err != ErrBlobClosed {
			t.Fatalf("published an interrupted refresh: %v", err)
		}
		if err := g.wait(t.Context()); err != nil || g.reader != nil {
			t.Fatalf("incomplete retirement: %v", err)
		}
		testPayloadGone(t, args)
	}
}
