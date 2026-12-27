//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A late storage fault on the second note, armed after both stream files have been read.
type testInlineStore struct {
	SidecarStore
	fault error
}

func (self *testInlineStore) Open(name string) (io.ReadCloser, error) {
	if self.fault != nil {
		return nil, self.fault
	}
	return self.SidecarStore.Open(name)
}

type testInlineStreams struct {
	testRecordBodySink
	world *testRecordBodyWorld
	store *testInlineStore
	slot  RecordSlot
	notes []*RecordSealedEntry
	fault error
}

func (self *testInlineStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{{SidecarId: self.world.writerId, Version: 1}}, nil
}

func (self *testInlineStreams) ReadStream(ctx context.Context, repoId Id, writerId Id, after uint64) ([]*RecordStreamVersion, error) {
	if after != 0 {
		return nil, ErrRecordStreamsUnavailable
	}
	self.store.fault = nil
	push := &RecordStreamVersion{Version: 1, SlotId: self.slot.SlotId, AuthPin: self.world.auth.Pin(), TimeMillis: 1762387200000}
	// The first note has two genuine locations. The second note arrives first but opens last.
	second, err := CopyToBlob(self.store, NewBlobBudget(0), bytes.NewReader(self.notes[1].EntryBytes(&self.slot.SlotId, 1)), -1)
	if err != nil {
		return nil, err
	}
	push.Entries = []*RecordStreamEntry{
		{Path: "e/0/0/2", Entry: second},
		{Path: "e/0/0/1", Entry: BlobOf(self.notes[0].EntryBytes(&self.slot.SlotId, 0))},
		{Path: "e/0/0/3", Entry: BlobOf(self.notes[0].EntryBytes(&self.slot.SlotId, 2))},
	}
	return []*RecordStreamVersion{push}, nil
}

func (self *testInlineStreams) ReadSlot(ctx context.Context, repoId Id, slotId Id) (*RecordSlot, error) {
	self.store.fault = self.fault
	return &self.slot, nil
}

// The ordinary local reader may borrow ciphertext through the push. A scratch fault after
// sorting must remain a read error. The retained notes own their bytes once the stream closes.
func TestRecordReaderLocalInlineRetry(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork, StorageModeHosted} {
		world := newTestRecordBodyWorld()
		logId := world.auth.logId
		host, reader, _ := testPinSession(t, logId)
		t.Cleanup(host.Close)
		world.writerId = reader.sidecarId
		world.auth.writerId = world.writerId
		store := &testInlineStore{SidecarStore: scratchStoreOf(reader.store)}
		fault := fmt.Errorf("scratch read: %w", ErrRecordBodyInvalid)
		streams := &testInlineStreams{world: world, store: store, slot: RecordSlot{SlotId: NewEvsSlotId()}, fault: fault}
		env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
		for _, text := range []string{"first", "second"} {
			note, err := RecordSeal(env, testRecordNoteArgs(logId, text))
			if err != nil {
				t.Fatal(err)
			}
			streams.notes = append(streams.notes, note)
		}
		streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
		record, err := host.Record()
		if err != nil {
			t.Fatal(err)
		}
		record.Bind(streams, func() RecordAuthView { return world.auth })
		var alarms int
		reader.alarm = func(*RecordAlarm) { alarms++ }
		tracker := host.storeTracker()
		tracker.inUse.Mode = mode
		err = reader.Sync(t.Context(), logId)
		log := reader.readLog(logId)
		if mode != StorageModeHosted {
			if err != fault || alarms != 0 || log.complete || log.pinIndex == nil || len(log.streamPushes[world.writerId]) != 0 ||
				len(log.ordered) != 1 || len(log.ordered[0].Copies) != 2 || log.streamVersions[world.writerId] != 0 {
				t.Fatalf("%s: fault changed the verified prefix, %d alarms, error %v", mode, alarms, err)
			}
			// Retry once on the same route and once across the conversion back to the hosted reader.
			if mode == StorageModeNetwork {
				tracker.inUse.Mode = StorageModeHosted
			}
			streams.fault = nil
			err = reader.Sync(t.Context(), logId)
		}
		entries := reader.Entries(logId)
		pushes := log.streamPushes[world.writerId]
		if err != nil || !log.complete || alarms != 0 || len(pushes) != 1 || len(pushes[0].Leaves) != 3 ||
			len(entries) != 2 || len(entries[0].Copies) != 2 || len(entries[1].Copies) != 1 ||
			entries[0].Copies[0].Path != "e/0/0/1" || entries[0].Copies[1].Path != "e/0/0/3" {
			t.Fatalf("%s: lost or repeated a location, %d alarms, error %v", mode, alarms, err)
		}
		for i, entry := range entries {
			body := &protocol.CoordinationBody{}
			if entry.State != RecordEntryLive || entry.BodyInvalid || !bytes.Equal(entry.SignedBytes, streams.notes[i].Signed) ||
				proto.Unmarshal(entry.Body, body) != nil || body.GetText() != []string{"first", "second"}[i] {
				t.Fatalf("%s: note %d changed after source close", mode, i+1)
			}
		}
	}
}

// Streams that give one push a part, and end with fault, where one is set, before the second.
type testPartedStreams struct {
	testRecordBodySink
	world  *testRecordBodyWorld
	slots  []*RecordSlot
	pushes []*RecordStreamVersion
	fault  error
	asked  []uint64
}

// One stream, as long as the pushes.
func (self *testPartedStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{{SidecarId: self.world.writerId, Version: uint64(len(self.pushes))}}, nil
}

// Visits the pushes past after one by one, ending with the fault before the second.
func (self *testPartedStreams) readStreamParts(ctx context.Context, repoId Id, writerId Id, after uint64, visit func(versions []*RecordStreamVersion) (bool, error)) error {
	self.asked = append(self.asked, after)
	for n := after; n < uint64(len(self.pushes)); n += 1 {
		if n == 1 && self.fault != nil {
			return self.fault
		}
		if stop, err := visit(self.pushes[n : n+1]); err != nil || stop {
			return err
		}
	}
	return nil
}

// The slot, or that it is not there.
func (self *testPartedStreams) ReadSlot(ctx context.Context, repoId Id, slotId Id) (*RecordSlot, error) {
	for _, slot := range self.slots {
		if slot.SlotId == slotId {
			return slot, nil
		}
	}
	return nil, ErrRecordStreamsUnavailable
}

// A sync canceled inside a stream keeps the pushes it verified, without calling the log read, and the next one asks for
// what comes after them.
func TestRecordReaderCanceledSyncGoesOnFromWhatItVerified(t *testing.T) {
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	host, reader, _ := testPinSession(t, logId)
	t.Cleanup(host.Close)
	world.writerId = reader.sidecarId
	world.auth.writerId = world.writerId
	streams := &testPartedStreams{world: world, fault: context.Canceled}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	for i, text := range []string{"first", "second"} {
		note, err := RecordSeal(env, testRecordNoteArgs(logId, text))
		if err != nil {
			t.Fatal(err)
		}
		slot := &RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{note.SlotRow(0)}}
		streams.slots = append(streams.slots, slot)
		streams.pushes = append(streams.pushes, &RecordStreamVersion{
			Version: uint64(i + 1), SlotId: slot.SlotId, AuthPin: world.auth.Pin(), TimeMillis: 1762387200000,
			Entries: []*RecordStreamEntry{{Path: fmt.Sprintf("e/0/0/%d", i+1), Entry: BlobOf(note.EntryBytes(&slot.SlotId, 0))}},
		})
	}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(streams, func() RecordAuthView { return world.auth })
	err = reader.Sync(t.Context(), logId)
	log := reader.readLog(logId)
	if !errors.Is(err, context.Canceled) || log.complete || log.streamVersions[world.writerId] != 1 || len(reader.Entries(logId)) != 1 {
		t.Fatalf("a canceled sync holds %d entries through %d, complete %t: %v", len(reader.Entries(logId)), log.streamVersions[world.writerId], log.complete, err)
	}
	streams.fault = nil
	if err := reader.Sync(t.Context(), logId); err != nil || !log.complete || len(reader.Entries(logId)) != 2 {
		t.Fatalf("the next sync holds %d entries, complete %t: %v", len(reader.Entries(logId)), log.complete, err)
	}
	if !slices.Equal(streams.asked, []uint64{0, 1}) {
		t.Fatalf("the syncs read on after %v", streams.asked)
	}
}

// Isolate one ordinary push, with its verified source already on disk. Passing one entry
// through the old collector alone exceeds the working set before any body opens.
func TestRecordReaderLocalInlineWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	store := evsTestDiskStore(t)
	env := testRecordSealEnv(t, world.writerId, world.key, testRecordSealedFixture().randoms[0])
	const count = 6 * 1024 * 1024
	sealed, err := RecordSeal(env, &RecordSealArgs{
		LogId: logId, Kind: RecordKindBlob, Source: RecordSourceObserved, TimeMillis: 1762387200000, PolicyVersion: 7,
		Body: &protocol.BlobBody{Path: "large.bin", Size: count, Content: make([]byte, count)},
	})
	if err != nil {
		t.Fatal(err)
	}
	slot := RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{sealed.SlotRow(0)}}
	streams := &testInlineStreams{world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(store)}, slot: slot}
	source, err := CopyToBlob(store, NewBlobBudget(0), bytes.NewReader(sealed.EntryBytes(&slot.SlotId, 0)), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	push := &RecordStreamVersion{
		Version: 1, SlotId: slot.SlotId, TimeMillis: 1762387200000, AuthPin: world.auth.Pin(),
		Entries: []*RecordStreamEntry{{Path: "e/0/0/1", Entry: source}},
	}
	reader := NewRecordReader(&RecordReaderArgs{Store: store, SidecarId: world.writerId})
	log := reader.readLog(logId)
	// readVersion only consults the local mode. The retry test covers its selection through Sync.
	log.pinIndex = &recordPinIndex{}
	var ahead bool
	growth := evsHeapGrowthWhile(t, func() {
		ahead, err = reader.readVersion(t.Context(), streams, world.auth, log, world.writerId, push, false)
	})
	if err != nil || ahead || len(log.ordered) != 1 || log.ordered[0].BodyInvalid ||
		log.ordered[0].BodyBlob == nil || log.ordered[0].BodyBlob.Size() < count || log.ordered[0].CommittedBlob == nil {
		t.Fatalf("inline body lost, ahead %t, error %v", ahead, err)
	}
	defer log.ordered[0].CommittedBlob.Close()
	var whole []byte
	control := evsHeapGrowthHeld(t, func() { whole, err = RecordStreamBytes(source) })
	runtime.KeepAlive(whole)
	runtime.KeepAlive(reader)
	runtime.KeepAlive(streams)
	if err != nil || control <= evsTestWorkingSetByteCount || growth >= evsTestWorkingSetByteCount {
		t.Fatalf("reading the push grew the heap by %d bytes and collecting the entry by %d, error %v", growth, control, err)
	}
}
