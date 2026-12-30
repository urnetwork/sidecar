//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"testing"
)

// Use the actual Sidecar.Record constructor on synthetic sealed storage.
// The unstarted host's explicit release stands in for the run-loop defer.
func testPinSession(t *testing.T, logId Id) (*Sidecar, *RecordReader, *recordPinHost) {
	t.Helper()
	disk := evsTestDiskStore(t).(*sealedStore)
	writer := Id{15: 1}
	host := &Sidecar{
		instance: disk.instance, networkId: disk.networkId, ctx: t.Context(), done: make(chan struct{}),
		settings: testDefaultSettings(), log: NewNoopLogger(), clock: clockOrReal(nil),
		identity: &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: writer},
	}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.closeRecordPinSession)
	reader := record.Reader()
	alias, err := host.Record()
	if err != nil || alias.Reader() != reader || reader.pinSession == nil {
		t.Fatalf("missing shared pin reader: %v", err)
	}
	session := reader.pinSession.(*recordPinHost)
	tracker := host.storeTracker()
	tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &writer}
	tracker.initialized = true
	auth := &testRecordVaultAuth{fuzzRecordAuth: &fuzzRecordAuth{logId: logId, writerId: writer}, memberId: Id{9}}
	record.Bind(RecordStreamsUnavailable{}, func() RecordAuthView { return auth })
	reader.alarm = nil
	return host, reader, session
}

func TestRecordPinSessionCold(t *testing.T) {
	logId, canonical := coldPinDocument(t, 1027, 1025)
	for _, raw := range [][]byte{canonical, append(append([]byte{}, canonical[:len(canonical)-1]...), `,"writers":[{},{"seq":99}],"streams":[{}]}`...)} {
		host, reader, session := testPinSession(t, logId)
		name := recordPinName(logId)
		if err := reader.chain.writeFile(name, raw); err != nil {
			t.Fatal(err)
		}
		want, err := readRecordPins(reader.chain, logId)
		if err != nil {
			t.Fatal(err)
		}
		if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
			t.Fatalf("cold Sync: %v", err)
		}
		log := reader.readLog(logId)
		if log.pinIndex == nil || !log.pinIndex.rows.stored || len(log.pins.streamVersions) != 0 || len(log.pins.writerHeads) > 1 || log.pins.writerHeads[reader.sidecarId] != want.writerHeads[reader.sidecarId] {
			t.Fatal("cold generation missing, retained full maps, or lost local head")
		}
		got, err := log.pinIndex.maps(t.Context())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("disk index differs from v1 decoder: %v", err)
		}
		if err := reader.chain.writeFile(name, []byte("invalid")); err != nil {
			t.Fatal(err)
		}
		tracker := host.storeTracker()
		tracker.current = StorageStoreRef{Mode: StorageModeHosted}
		for _, mode := range []StorageMode{StorageModeIsland, "", StorageModeHosted, StorageModeNetwork} {
			tracker.inUse.Mode, tracker.provisional = mode, mode == ""
			if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
				t.Fatalf("mode change reread the durable path: %v", err)
			}
			if mode != StorageModeHosted {
				if log.pinIndex == nil || len(session.owned) != 1 {
					t.Fatalf("wrong generation count for %s", mode)
				}
			} else if log.pinIndex != nil || len(session.owned) != 0 || !reflect.DeepEqual(log.pins, want) {
				t.Fatal("hosted maps did not survive mode conversion")
			}
		}
		host.Close()
		host.closeRecordPinSession()
		host.closeRecordPinSession()
		if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed || len(session.owned) != 0 {
			t.Fatalf("retired alias: %v", err)
		}
		files, err := session.scratch.List("")
		if err != nil || len(files) != 0 {
			t.Fatalf("release left %d files: %v", len(files), err)
		}
	}
}

// An island's reader keeps only its own head in memory, and still answers for every other writer (PROG-3).
func TestRecordPinSessionWriterHeads(t *testing.T) {
	logId, canonical := coldPinDocument(t, 1027, 1025)
	host, reader, _ := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordPinName(logId), canonical); err != nil {
		t.Fatal(err)
	}
	want, err := readRecordPins(reader.chain, logId)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatalf("cold Sync: %v", err)
	}
	log := reader.readLog(logId)
	if log.pinIndex == nil || len(log.pins.writerHeads) > 1 || len(want.writerHeads) < 2 {
		t.Fatalf("the pins of %d writers are not indexed", len(want.writerHeads))
	}
	unpinned := NewId()
	want.writerHeads[unpinned] = RecordChainHead{}
	for writer, head := range want.writerHeads {
		if got, err := reader.pinnedHead(log, writer); err != nil || got != head {
			t.Fatalf("the pinned head of %s is %+v, want %+v: %v", writer, got, head, err)
		}
	}
	host.closeRecordPinSession()
	if _, err := reader.pinnedHead(log, unpinned); err != ErrSidecarClosed {
		t.Fatalf("a closed reader's pinned head: %v", err)
	}
}

// A successful rename with an error reported afterwards.
type pinLateFailure struct {
	SidecarStore
	fault error
	// called after the commit, before its failure is told; nil for nothing
	committed func()
}
type pinLateWriter struct {
	SidecarStoreWriter
	fault     error
	committed func()
}

func (self *pinLateFailure) Create(name string) (SidecarStoreWriter, error) {
	file, err := self.SidecarStore.Create(name)
	if err != nil {
		return nil, err
	}
	return &pinLateWriter{SidecarStoreWriter: file, fault: self.fault, committed: self.committed}, nil
}
func (self *pinLateWriter) Commit() error {
	if err := self.SidecarStoreWriter.Commit(); err != nil {
		return err
	}
	if self.committed != nil {
		self.committed()
	}
	return self.fault
}

func TestRecordPinSessionSwap(t *testing.T) {
	logId := Id{21}
	_, reader, session := testPinSession(t, logId)
	local, missing, behind := reader.sidecarId, Id{2}, Id{3}
	original := &recordPins{streamVersions: map[Id]uint64{missing: 4, local: 2}, writerHeads: map[Id]RecordChainHead{
		local: {Seq: 1, Leaf: [32]byte{11}}, missing: {Seq: 9}, behind: {Seq: 7},
	}}
	if err := writeRecordPins(reader.chain, logId, original); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatal(err)
	}
	log := reader.readLog(logId)
	old := log.pinIndex
	log.streamVersions[local] = 3
	log.streamVersions[missing] = 1
	log.writerChains[local] = &recordReadChain{head: 2, seqLeafs: map[uint64][sha256.Size]byte{1: {13}, 2: {14}}}
	log.writerChains[behind] = &recordReadChain{head: 1, seqLeafs: map[uint64][sha256.Size]byte{1: {1}}}
	alarms := map[Id]SidecarRecordAlarm{}
	reader.alarm = func(alarm *RecordAlarm) { alarms[*alarm.SidecarId] = alarm.Reason }
	reader.streams = func() RecordStreams { return &testRecordBodySink{} }
	store := reader.chain.store
	fault := errors.New("commit after replacement")
	reader.chain.store = &pinLateFailure{SidecarStore: store, fault: fault}
	if err := reader.Sync(t.Context(), logId); err != fault {
		t.Fatalf("wrong commit result: %v", err)
	}
	got, err := log.pinIndex.maps(t.Context())
	if err != nil || !reflect.DeepEqual(got, original) || old != log.pinIndex || len(session.owned) != 1 || log.complete {
		t.Fatalf("failed commit lost warm pins: %v", err)
	}
	if len(alarms) != 3 || alarms[missing] != SidecarRecordAlarmChainGap || alarms[behind] != SidecarRecordAlarmChainGap || alarms[local] != SidecarRecordAlarmChainFork {
		t.Fatalf("wrong findings: %v", alarms)
	}
	reader.chain.store = store
	durable, err := readRecordPins(reader.chain, logId)
	if err != nil || durable.streamVersions[missing] != 4 || durable.streamVersions[local] != 3 || durable.writerHeads[local] != original.writerHeads[local] || durable.writerHeads[behind].Seq != 7 || durable.writerHeads[missing].Seq != 9 {
		t.Fatalf("incorrect candidate: %v %v", durable, err)
	}
	if err := reader.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	if log.pinIndex == old || !log.complete || !old.rows.closed.Load() || !log.pinIndex.retainedGap || log.pins.writerHeads[local] != durable.writerHeads[local] || len(session.owned) != 1 {
		t.Fatal("replacement did not publish the exact program view or retire old scratch")
	}
}

// A rewind would alarm if the pinned version could be read.
type pinHeadStreams struct {
	testRecordBodySink
	stream Id
}

func (self *pinHeadStreams) Streams(context.Context, Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{{SidecarId: self.stream, Version: 0}}, nil
}

func TestRecordPinSessionWarmFault(t *testing.T) {
	logId, raw := coldPinDocument(t, 2, 2)
	_, reader, session := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordPinName(logId), raw); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatal(err)
	}
	log := reader.readLog(logId)
	index := log.pinIndex
	reader.alarm = func(alarm *RecordAlarm) { t.Fatalf("unexpected alarm %v", alarm) }
	reader.streams = func() RecordStreams { return &pinHeadStreams{stream: reader.sidecarId} }
	scratch := session.scratch.SidecarStore
	fault := errors.New("warm read failed")
	session.scratch.SidecarStore = &coldPinStore{SidecarStore: scratch, openErr: fault}
	if err := reader.Sync(t.Context(), logId); !errors.Is(err, fault) || log.pinIndex != index || log.complete {
		t.Fatalf("lost warm fault: %v", err)
	}
	session.scratch.SidecarStore = scratch
	version, err := reader.pinnedVersion(log, reader.sidecarId)
	if err != nil || version == 0 {
		t.Fatalf("installed generation lost after fault: %d %v", version, err)
	}
}

func TestRecordPinSessionSourcePrecedence(t *testing.T) {
	logId := Id{11}
	_, _, session := testPinSession(t, logId)
	source, spill := errors.New("read"), errors.New("spill")
	session.scratch.SidecarStore = &recordPinWriteProbe{SidecarStore: session.scratch.SidecarStore, createErr: spill}
	for _, c := range []struct {
		size           int
		finalErr, want error
	}{
		{size: blobChunkByteCount, finalErr: source, want: source},
		{size: blobChunkByteCount + 2, finalErr: source, want: source},
		{size: blobChunkByteCount + 2, want: spill},
		{size: recordChainMaxByteCount + 1, want: ErrRecordChainCorrupt},
		{size: recordChainMaxByteCount + 1, finalErr: source, want: source},
	} {
		input := &coldPinStore{padding: c.size, finalErr: c.finalErr}
		blob, err := session.replay(input, logId)
		if blob != nil || !errors.Is(err, c.want) || input.opens != 1 || input.closes != 1 || input.delivered != c.size || input.afterEnd != 0 {
			t.Fatalf("got %v after %d bytes, want %v after %d", err, input.delivered, c.want, c.size)
		}
	}
}

func TestRecordPinSessionCallbackClose(t *testing.T) {
	logId, raw := coldPinDocument(t, 1, 2)
	host, reader, session := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordPinName(logId), raw); err != nil {
		t.Fatal(err)
	}
	reader.streams = func() RecordStreams { return &testRecordBodySink{} }
	count := 0
	reader.alarm = func(alarm *RecordAlarm) {
		count++
		host.Close()
		host.closeRecordPinSession()
		if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed {
			t.Fatalf("retired callback reentry: %v", err)
		}
	}
	if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed || count != 1 || len(session.owned) != 0 {
		t.Fatalf("callback shutdown: %v after %d alarms", err, count)
	}
	after, err := reader.chain.readFile(recordPinName(logId))
	if err != nil || !reflect.DeepEqual(after, raw) {
		t.Fatalf("retired candidate reached disk: %v", err)
	}
}

// Hold a page read while the host shuts down.
type pinSessionBarrier struct {
	SidecarStore
	started, allow chan struct{}
}

func (self *pinSessionBarrier) Open(name string) (io.ReadCloser, error) {
	close(self.started)
	<-self.allow
	return self.SidecarStore.Open(name)
}

func TestRecordPinSessionDrain(t *testing.T) {
	logId, raw := coldPinDocument(t, 1, 1)
	host, reader, session := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordPinName(logId), raw); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatal(err)
	}
	log := reader.readLog(logId)
	barrier := &pinSessionBarrier{SidecarStore: session.scratch.SidecarStore, started: make(chan struct{}), allow: make(chan struct{})}
	session.scratch.SidecarStore = barrier
	read := make(chan error, 1)
	go func() {
		_, err := reader.pinnedVersion(log, Id{})
		read <- err
	}()
	<-barrier.started
	host.Close()
	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			host.closeRecordPinSession()
			done <- struct{}{}
		}()
	}
	refused := session.enter()
	if refused == nil {
		session.leave()
	}
	close(barrier.allow)
	if err := <-read; err != nil || refused != ErrSidecarClosed {
		t.Fatalf("admitted read %v and late admission %v", err, refused)
	}
	<-done
	<-done
	if len(session.owned) != 0 || !log.pinIndex.rows.closed.Load() {
		t.Fatal("host stopped before reader release")
	}
}

func TestRecordPinSessionCallbackPanic(t *testing.T) {
	logId, raw := coldPinDocument(t, 1, 2)
	_, reader, session := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordPinName(logId), raw); err != nil {
		t.Fatal(err)
	}
	reader.streams = func() RecordStreams { return &testRecordBodySink{} }
	fault := errors.New("callback failed")
	reader.alarm = func(alarm *RecordAlarm) { panic(fault) }
	for range 2 {
		func() {
			defer func() {
				if recover() != fault {
					t.Fatal("alarm did not reach caller")
				}
			}()
			reader.Sync(t.Context(), logId)
		}()
		if len(session.owned) != 1 || !session.owned[reader.readLog(logId).pinIndex.rows] {
			t.Fatal("abandoned candidate or lost previous generation")
		}
	}
}

// A program's run of another writer is judged against that writer's head in the index too: the pins held in memory name
// this device's own stream alone, by which no other writer's run would ever open.
func TestProgramRunsOtherWriterIsPinnedByTheIndex(t *testing.T) {
	logId, canonical := coldPinDocument(t, 1027, 1025)
	_, reader, _ := testPinSession(t, logId)
	if err := reader.chain.writeFile(recordPinName(logId), canonical); err != nil {
		t.Fatal(err)
	}
	want, err := readRecordPins(reader.chain, logId)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), logId); err != ErrRecordStreamsUnavailable {
		t.Fatalf("cold Sync: %v", err)
	}
	log := reader.readLog(logId)
	store, looked := &ProgramStore{record: &SidecarRecord{reader: reader}}, 0
	for writer, head := range want.writerHeads {
		if _, held := log.pins.writerHeads[writer]; held {
			continue
		}
		if looked += 1; looked == 8 {
			break
		}
		// nothing of the writer's record is read yet, so the view names how far it is pinned
		log.writerChains[writer] = newRecordReadChain()
		var behind *programRecordBehindError
		if err := store.viewProgramWriterOnce(t.Context(), logId, writer, Id{}, nil); !errors.As(err, &behind) || behind.pinned != head.Seq || head.Seq == 0 {
			t.Fatalf("another writer's run, pinned at %d: %v", head.Seq, err)
		}
	}
	if looked == 0 {
		t.Fatal("the pins in memory name every writer")
	}
}
