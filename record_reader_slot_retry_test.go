//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

type testInlineSlotRetry struct {
	testInlineStreams
}

func (self *testInlineSlotRetry) ReadStream(ctx context.Context, repoId Id, writerId Id, after uint64) ([]*RecordStreamVersion, error) {
	pushes, err := self.testInlineStreams.ReadStream(ctx, repoId, writerId, after)
	if err == nil {
		pushes[0].Bodies = []*RecordStreamBodyFile{{Path: "s/0/0/1", PaddedByteCount: 4096}}
	}
	return pushes, err
}

func (self *testInlineSlotRetry) ReadSlot(ctx context.Context, repoId Id, slotId Id) (*RecordSlot, error) {
	if self.fault != nil {
		return nil, self.fault
	}
	return &self.slot, nil
}

func (self *testInlineSlotRetry) ReadBody(ctx context.Context, repoId Id, writerId Id, version uint64, path string) (*Blob, error) {
	if version != 1 || path != "s/0/0/1" {
		return nil, ErrRecordStreamsUnavailable
	}
	return BlobOf(self.notes[0].BodyBytes()), nil
}

// A first slot read can already follow several verified locations. A failed push
// leaves the body listing for its retry and each location must still occur once.
func TestRecordReaderLocalSlotRetry(t *testing.T) {
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, _ := testPinSession(t, logId)
	t.Cleanup(host.Close)
	world.writerId = reader.sidecarId
	world.auth.writerId = world.writerId
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	piece := []byte("session piece")
	sum := sha256.Sum256(piece)
	want := &protocol.SessionBlobBody{PartSha256: sum[:], Count: 1, Content: piece}
	args := testRecordNoteArgs(logId, "")
	args.Kind, args.Body = RecordKindSessionBlob, want
	first, err := RecordSeal(env, args)
	if err != nil {
		t.Fatal(err)
	}
	second, err := RecordSeal(env, testRecordNoteArgs(logId, "inline note"))
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("read slot")
	streams := &testInlineSlotRetry{testInlineStreams: testInlineStreams{
		world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)}, fault: fault,
		slot:  RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{first.SlotRow(0), second.SlotRow(1), first.SlotRow(2)}},
		notes: []*RecordSealedEntry{first, second},
	}}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(streams, func() RecordAuthView { return world.auth })
	var alarms int
	reader.alarm = func(*RecordAlarm) { alarms++ }
	host.storeTracker().inUse.Mode = StorageModeIsland
	log := reader.readLog(logId)
	for attempt := range 2 {
		err := reader.Sync(t.Context(), logId)
		if err != fault || alarms != 0 || log.complete || log.streamVersions[world.writerId] != 0 || len(log.streamPushes[world.writerId]) != 0 ||
			len(log.ordered) != 1 || log.ordered[0].State != RecordEntryWithheld || len(log.ordered[0].Copies) != 2 ||
			log.ordered[0].Copies[0].BodyVersion != 0 || log.ordered[0].Copies[1].BodyVersion != 0 {
			t.Fatalf("slot failure %d changed the prefix, %d alarms, error %v", attempt+1, alarms, err)
		}
	}
	streams.fault = nil
	err = reader.Sync(t.Context(), logId)
	pushes := log.streamPushes[world.writerId]
	entries := reader.Entries(logId)
	if err != nil || alarms != 0 || !log.complete || len(pushes) != 1 || len(pushes[0].Leaves) != 3 ||
		len(entries) != 2 || len(entries[0].Copies) != 2 || entries[0].State != RecordEntryDeferred ||
		entries[1].State != RecordEntryLive || len(entries[1].Copies) != 1 {
		t.Fatalf("retry changed the push, %d alarms, error %v", alarms, err)
	}
	a, b := entries[0].Copies[0], entries[0].Copies[1]
	if a.Path != "e/0/0/1" || a.BodyPath != "s/0/0/1" || a.BodyVersion != 1 || a.BodyByteCount != 4096 ||
		b.Path != "e/0/0/3" || b.BodyPath != "" || b.BodyVersion != 0 {
		t.Fatalf("listing applied to the wrong location: %+v %+v", a, b)
	}
	n, err := reader.FetchBodies(t.Context(), logId, nil)
	entry, ok := reader.Entry(logId, first.EntryId)
	got := &protocol.SessionBlobBody{}
	if err != nil || n != 1 || alarms != 0 || !ok || entry.State != RecordEntryLive || proto.Unmarshal(entry.Body, got) != nil || !proto.Equal(got, want) {
		t.Fatalf("fetched %d after retry, %d alarms, error %v", n, alarms, err)
	}
}
