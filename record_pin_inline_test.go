//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

type testPinInlineStreams struct {
	*testPinFetchStreams
	auth   RecordAuthView
	inputs []*Blob
	orphan bool
}

func (self *testPinInlineStreams) ReadStream(ctx context.Context, logId, writer Id, after uint64) ([]*RecordStreamVersion, error) {
	pushes, err := self.testInlineStreams.ReadStream(ctx, logId, writer, after)
	if err != nil {
		return nil, err
	}
	for _, entry := range pushes[0].Entries {
		self.inputs = append(self.inputs, entry.Entry)
	}
	if self.orphan {
		pushes[0].Bodies = []*RecordStreamBodyFile{{Path: "s/0/0/9", PaddedByteCount: 4096}}
	}
	return pushes, nil
}

// Same verified stream and two actual locations as LocalInlineRetry.
// A separate signing chain on request yields two entries at seq one.
func testPinInline(t *testing.T, mode StorageMode, fork bool) (*Sidecar, *RecordReader, *testPinInlineStreams) {
	t.Helper()
	world := newTestRecordBodyWorld()
	host, reader, _ := testPinSession(t, world.auth.logId)
	t.Cleanup(host.Close)
	host.storeTracker().inUse.Mode = mode
	world.writerId, world.auth.writerId = reader.sidecarId, reader.sidecarId
	record, err := host.Record()
	if err != nil || reader != record.Reader() {
		t.Fatalf("lost enrolled record: %v", err)
	}
	streams := &testPinInlineStreams{
		testPinFetchStreams: &testPinFetchStreams{testInlineStreams: testInlineStreams{
			world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(reader.store)}, slot: RecordSlot{SlotId: NewEvsSlotId()},
		}},
		auth: world.auth,
	}
	draws := testRecordSealedFixture().randoms
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(draws...))
	for i, text := range []string{"first", "second"} {
		if i == 1 && fork {
			env = testRecordSealEnv(t, world.writerId, world.key, draws[1])
		}
		note, err := RecordSeal(env, testRecordNoteArgs(world.auth.logId, text))
		if err != nil || note.BodyApart || fork && note.Seq != 1 {
			t.Fatalf("missing inline note: %v", err)
		}
		streams.notes = append(streams.notes, note)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	record.Bind(streams, func() RecordAuthView { return streams.auth })
	return host, reader, streams
}

func (self *testPinInlineStreams) stopped(t *testing.T, reader *RecordReader, count int) {
	t.Helper()
	logId, writer := self.world.auth.logId, self.world.writerId
	log := reader.readLog(logId)
	if len(self.inputs) != 3 || log.complete || len(reader.Entries(logId)) != count || len(log.leafEntries) != count ||
		len(log.streamPushes[writer]) != 0 || log.streamVersions[writer] != 0 {
		t.Fatalf("retirement changed the prefix of %d", count)
	}
	for _, input := range self.inputs {
		if !input.closed.Load() {
			t.Fatal("stream input leaked")
		}
	}
	pins, err := readRecordPins(reader.chain, logId)
	if err != nil || len(pins.streamVersions) != 0 || len(pins.writerHeads) != 0 {
		t.Fatalf("retired push advanced pins: %v", err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed {
		t.Fatalf("retired sync reentered: %v", err)
	}
}

func TestRecordPinInlineSlot(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		for _, stop := range []string{"success", "fault", "canceled"} {
			host, reader, streams := testPinInline(t, mode, false)
			logId := streams.world.auth.logId
			ctx, cancel := context.WithCancel(t.Context())
			fault := errors.New("slot read failed")
			want := ErrSidecarClosed
			if stop == "fault" {
				want = fault
			} else if stop == "canceled" {
				want = context.Canceled
			}
			streams.onSlot = func() (*RecordSlot, error) {
				if stop == "canceled" {
					cancel()
				}
				testPinFetchStop(t, host, reader, logId)
				if stop == "fault" {
					return nil, fault
				}
				return &streams.slot, nil
			}
			err := reader.Sync(ctx, logId)
			cancel()
			if err != want || streams.slots != 1 || len(reader.readLog(logId).writerChains) != 0 {
				t.Fatalf("%s %s: %v", mode, stop, err)
			}
			streams.stopped(t, reader, 0)
		}
	}
}

func testPinInlineNote(t *testing.T, streams *testPinInlineStreams, row *RecordReadEntry) {
	t.Helper()
	for i, note := range streams.notes {
		if row.EntryId != note.EntryId {
			continue
		}
		body := &protocol.CoordinationBody{}
		if !bytes.Equal(row.SignedBytes, note.Signed) || !bytes.Equal(row.Salt, note.Salt) || row.State != RecordEntryLive ||
			proto.Unmarshal(row.BodyBytes(), body) != nil || body.GetText() != []string{"first", "second"}[i] {
			t.Fatal("lost previously published header, body or salt")
		}
		return
	}
	t.Fatal("unknown entry")
}

// At the fork alarm the earlier public alias and the chain verdict
// already exist. The forked row is still local to the retiring call.
func TestRecordPinInlineFork(t *testing.T) {
	for _, stop := range []string{"inline", "spilled", "panic"} {
		host, reader, streams := testPinInline(t, StorageModeNetwork, true)
		logId := streams.world.auth.logId
		wantFiles := 0
		if stop != "inline" {
			settings := *reader.settings
			settings.ReadBodyByteCount = 1
			reader.settings = &settings
			wantFiles = 1
		}
		var prior *RecordReadEntry
		fault := errors.New("alarm interrupted")
		reader.alarm = func(alarm *RecordAlarm) {
			rows := reader.Entries(logId)
			chain := reader.readLog(logId).writerChains[reader.sidecarId]
			if alarm.Reason != SidecarRecordAlarmChainFork || len(rows) != 1 || chain == nil || len(chain.forkedLeafs) != 1 || prior != nil {
				t.Fatal("alarm landed outside its prior chain boundary")
			}
			prior = rows[0]
			testPinFetchStop(t, host, reader, logId)
			if stop == "panic" {
				panic(fault)
			}
		}
		func() {
			if stop == "panic" {
				defer func() {
					if recover() != fault {
						t.Fatal("lost alarm panic")
					}
				}()
			}
			if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed {
				t.Fatalf("missing post-alarm refusal: %v", err)
			}
		}()
		streams.stopped(t, reader, 1)
		if prior == nil || (prior.CommittedBlob != nil) != (wantFiles == 1) {
			t.Fatal("wrong prior payload representation")
		}
		testPinInlineNote(t, streams, prior)
		held, ok := reader.EntryOfLeaf(logId, prior.Leaf)
		if !ok || held.CommittedBlob != prior.CommittedBlob || len(held.Copies) != len(prior.Copies) {
			t.Fatal("retirement replaced a published alias")
		}
		testPinInlineNote(t, streams, held)
		files, err := scratchStoreOf(reader.store).List(blobDirectory)
		if err != nil || len(files) != wantFiles {
			t.Fatalf("unpublished plaintext survived: %v, %d files", err, len(files))
		}
		if prior.CommittedBlob != nil {
			if err := prior.CommittedBlob.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

type testPinInlineAuth struct {
	RecordAuthView
	beforeKind func()
}

func (self *testPinInlineAuth) AtPosition(version uint64) (RecordAuthView, error) {
	self.beforeKind()
	return self.RecordAuthView.AtPosition(version)
}

// Stop during kind admission of the duplicate at the second location.
func TestRecordPinInlineCopy(t *testing.T) {
	host, reader, streams := testPinInline(t, StorageModeHosted, false)
	logId := streams.world.auth.logId
	var prior *RecordReadEntry
	streams.auth = &testPinInlineAuth{RecordAuthView: streams.auth, beforeKind: func() {
		rows := reader.Entries(logId)
		if len(rows) == 1 && prior == nil {
			prior = rows[0]
			testPinFetchStop(t, host, reader, logId)
		}
	}}
	if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed {
		t.Fatalf("copy after stop: %v", err)
	}
	streams.stopped(t, reader, 1)
	held, ok := reader.Entry(logId, streams.notes[0].EntryId)
	if !ok || prior == nil || len(prior.Copies) != 1 || len(held.Copies) != 1 || held.Copies[0].Path != "e/0/0/1" {
		t.Fatal("changed a prior location")
	}
	testPinInlineNote(t, streams, prior)
	testPinInlineNote(t, streams, held)
}

// A callback after the last arrival and before the whole push can
// still retire the session. All accepted entries remain available.
func TestRecordPinInlineOrphan(t *testing.T) {
	host, reader, streams := testPinInline(t, StorageModeIsland, false)
	logId := streams.world.auth.logId
	streams.orphan = true
	calls := 0
	reader.alarm = func(alarm *RecordAlarm) {
		calls++
		if alarm.Reason != SidecarRecordAlarmBadEntry || len(reader.Entries(logId)) != 2 {
			t.Fatal("unexpected orphan boundary")
		}
		testPinFetchStop(t, host, reader, logId)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed || calls != 1 {
		t.Fatalf("orphan retirement: %v after %d alarms", err, calls)
	}
	streams.stopped(t, reader, 2)
	for _, row := range reader.Entries(logId) {
		testPinInlineNote(t, streams, row)
	}
}

func TestRecordPinInlineConcurrent(t *testing.T) {
	host, reader, streams := testPinInline(t, StorageModeNetwork, false)
	logId := streams.world.auth.logId
	started, resume := make(chan struct{}), make(chan struct{})
	streams.onSlot = func() (*RecordSlot, error) {
		close(started)
		<-resume
		return &streams.slot, nil
	}
	result := make(chan error, 1)
	go func() { result <- reader.Sync(t.Context(), logId) }()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("missed slot: %v", err)
	}
	host.Close()
	host.closeRecordPinSession()
	close(resume)
	if err := <-result; err != ErrSidecarClosed {
		t.Fatalf("retired slot read: %v", err)
	}
	streams.stopped(t, reader, 0)
}

func TestRecordPinInlineStandalone(t *testing.T) {
	host, enrolled, streams := testPinInline(t, StorageModeIsland, false)
	logId := streams.world.auth.logId
	testPinFetchStop(t, host, enrolled, logId)
	reader := NewRecordReader(&RecordReaderArgs{
		SidecarId: streams.world.writerId, Store: evsTestDiskStore(t),
		Streams: func() RecordStreams { return streams },
		Auth:    func() RecordAuthView { return streams.auth },
	})
	if err := reader.Sync(t.Context(), logId); err != nil || reader.pinSession != nil {
		t.Fatalf("independent sync: %v", err)
	}
	rows := reader.Entries(logId)
	log := reader.readLog(logId)
	if len(rows) != 2 || len(rows[0].Copies) != 2 || !log.complete ||
		len(log.streamPushes[reader.sidecarId]) != 1 || log.streamVersions[reader.sidecarId] != 1 {
		t.Fatal("independent publication changed")
	}
	for _, row := range rows {
		testPinInlineNote(t, streams, row)
	}
}
