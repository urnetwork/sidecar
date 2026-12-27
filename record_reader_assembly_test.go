//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// All records monitor the shared reader. Only enrollment installs the
// pinned history wake, the writer's bounded review pass (QD-2051), the
// writing of answers that a revoked approval waits for and the pass that
// closes the days of the inventory of agents.
func testRecordAssembly(t *testing.T, record *SidecarRecord, reader *RecordReader, enrolled bool) {
	t.Helper()
	if reader == nil || record.Reader() != reader || record.Ingester().reader != reader ||
		record.Approvals().reader != reader || record.Accounting().reader != reader ||
		record.Log().record != record || record.export.record != record || len(reader.logs) != 0 {
		t.Fatal("record did not share one unused reader")
	}
	if enrolled {
		if reader.pinSession == nil || len(reader.syncHooks) != 2 || len(record.tendHooks) != 3 || record.inventory == nil {
			t.Fatalf("enrolled reader lost its pins, monitor, history wake, review pass, revoked answers or the inventory's pass: %d sync hooks, %d tend hooks",
				len(reader.syncHooks), len(record.tendHooks))
		}
	} else if reader.pinSession != nil || len(reader.syncHooks) != 1 || len(record.tendHooks) != 0 {
		t.Fatal("standalone reader must have only the log monitor")
	}
}

func TestRecordReaderAssemblyFactory(t *testing.T) {
	world := newTestRecordBodyWorld()
	args := &SidecarRecordArgs{
		SidecarId: world.writerId, Store: evsTestDiskStore(t), Sign: testRecordSigner(world.writerId, world.key),
		Settings: defaultSidecarRecordSettings(), Auth: func() RecordAuthView { return world.auth }, Streams: world.streams,
	}
	var selected *RecordReader
	calls := 0
	makeReader := func(input *RecordReaderArgs) (*RecordReader, error) {
		calls++
		if input.Store != args.Store || input.SidecarId != args.SidecarId || input.Settings != args.Settings ||
			input.Auth() != world.auth || input.Streams() != world.streams {
			t.Fatal("wrong reader arguments")
		}
		selected = NewRecordReader(input)
		return selected, nil
	}
	if got, err := newSidecarRecord(nil, makeReader); got != nil || !errors.Is(err, ErrRecordDraftInvalid) || calls != 0 {
		t.Fatal("constructed a reader for invalid arguments")
	}
	record, err := newSidecarRecord(args, makeReader)
	if err != nil || calls != 1 {
		t.Fatalf("reader factory called %d times, error %v", calls, err)
	}
	testRecordAssembly(t, record, selected, false)
}

// Observe queue registration without invoking delivery.
type testRecordAssemblyBinding struct {
	RecordStreams
	recordQueueBinding
	writer *recordWriter
}

func (self *testRecordAssemblyBinding) bindRecordQueue(writer *recordWriter) {
	self.writer = writer
}

// A failed factory may have allocated its reader. Neither that reader nor
// the writer may escape to the monitor, a queue binding or the host cache.
func TestRecordReaderAssemblyFailure(t *testing.T) {
	world := newTestRecordBodyWorld()
	disk := evsTestDiskStore(t).(*sealedStore)
	streams := &testRecordAssemblyBinding{RecordStreams: world.streams}
	args := &SidecarRecordArgs{
		SidecarId: world.writerId, Store: disk, Sign: testRecordSigner(world.writerId, world.key),
		Settings: defaultSidecarRecordSettings(), Streams: streams,
	}
	var rejected *RecordReader
	fault := errors.New("reader unavailable")
	fail := func(input *RecordReaderArgs) (*RecordReader, error) {
		rejected = NewRecordReader(input)
		return rejected, fault
	}
	if got, err := newSidecarRecord(args, fail); err != fault || got != nil || streams.writer != nil ||
		rejected == nil || len(rejected.syncHooks) != 0 {
		t.Fatalf("failed construction exposed a reader or writer, error %v", err)
	}
	record, err := NewSidecarRecord(args)
	if err != nil || record == nil || streams.writer != record.writer || record.reader == rejected {
		t.Fatalf("standalone retry did not bind its own writer, error %v", err)
	}
	host := &Sidecar{ctx: t.Context(), done: make(chan struct{}), settings: testDefaultSettings(), log: NewNoopLogger()}
	t.Cleanup(host.closeRecordPinSession)
	host.instance, host.networkId = disk.instance, disk.networkId
	host.identity = &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: world.writerId}
	rejected = nil
	if got, err := host.enrolledRecord(fail); err != fault || got != nil || host.records.record != nil ||
		host.records.pinSession != nil || rejected == nil || rejected.pinSession != nil || len(rejected.syncHooks) != 0 {
		t.Fatalf("failed enrollment published a reader or acquired pins, error %v", err)
	}
	alias, err := host.Record()
	if err != nil || alias == nil || alias.reader == rejected || alias.reader.pinSession == nil {
		t.Fatalf("failed enrollment prevented ordinary retry, error %v", err)
	}
	testRecordAssembly(t, alias, alias.reader, true)
	rejected = nil
	if cached, err := host.enrolledRecord(fail); err != nil || cached != alias || rejected != nil {
		t.Fatalf("cached enrollment constructed another reader, error %v", err)
	}
}

func TestRecordReaderAssemblyStandalone(t *testing.T) {
	world := newTestRecordBodyWorld()
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId: world.writerId, Store: evsTestDiskStore(t), Sign: testRecordSigner(world.writerId, world.key),
		Settings: defaultSidecarRecordSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	testRecordAssembly(t, record, record.Reader(), false)
}

// No whole-entry getter. The installed ingester can use only its shared
// reader's Sync and metadata, including an unchanged first Sync error.
type testRecordIngestMetadata struct {
	recordIngestReader
	calls int
}

func (self *testRecordIngestMetadata) Sync(ctx context.Context, logId Id) error {
	self.calls++
	return self.recordIngestReader.Sync(ctx, logId)
}

func TestRecordReaderAssemblyEnrolled(t *testing.T) {
	disk := evsTestDiskStore(t).(*sealedStore)
	host := &Sidecar{ctx: t.Context(), done: make(chan struct{}), settings: testDefaultSettings(), log: NewNoopLogger()}
	t.Cleanup(host.closeRecordPinSession)
	refuses := func(want error) {
		t.Helper()
		if record, err := host.Record(); record != nil || !errors.Is(err, want) || host.records.pinSession != nil || host.records.record != nil {
			t.Fatalf("premature record or pin ownership, error %v, want %v", err, want)
		}
	}
	refuses(ErrSidecarStoreLocked)
	host.instance, host.networkId = disk.instance, disk.networkId
	refuses(ErrSidecarNoIdentity)
	world := newTestRecordBodyWorld()
	host.identity = &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: world.writerId}
	settings := host.settings.Record
	host.settings.Record = nil
	refuses(ErrRecordDraftInvalid)
	host.settings.Record = settings
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	reader := record.Reader()
	testRecordAssembly(t, record, reader, true)
	pins, ok := reader.pinSession.(*recordPinHost)
	if !ok || pins.host != host || pins.networkId != *disk.networkId || host.records.pinSession != pins {
		t.Fatal("missing enrollment owner")
	}
	tracker := host.storeTracker()
	tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &world.writerId}
	tracker.initialized = true
	logId := world.auth.logId
	// Before the first bind, the island has no session component to confirm capacity.
	if room := record.writer.historyBytesLeft(logId); room != 0 {
		t.Fatalf("enrolled writer before bind has %d bytes of history room, want 0", room)
	}
	fault := errors.New("listing interrupted")
	first := &testRunEntriesStreams{err: fault}
	record.Bind(first, func() RecordAuthView { return world.auth })
	ingester := record.Ingester()
	observed := &testRecordIngestMetadata{recordIngestReader: ingester.reader}
	ingester.reader = observed
	if err := ingester.Ingest(t.Context(), logId); err != fault || observed.calls != 1 || first.calls != 1 {
		t.Fatalf("ingest read %d times, listed %d times, error %v", observed.calls, first.calls, err)
	}
	ingester.reader = observed.recordIngestReader
	second := &testRunEntriesStreams{}
	record.Bind(second, nil)
	alias, err := host.Record()
	if err != nil || alias != record || alias.Reader() != reader || reader.pinSession != pins {
		t.Fatalf("rebind replaced the shared reader: %v", err)
	}
	if err := alias.Reader().Sync(t.Context(), logId); err != nil || second.calls != 1 || first.calls != 1 {
		t.Fatalf("unexpected rebound read: %v", err)
	}
	if log := reader.readLog(logId); log.pinIndex == nil || log.payloadReserved {
		t.Fatal("enrolled vault lost its ordinary pin and payload mode")
	}
	host.Close()
	host.closeRecordPinSession()
	if err := reader.Sync(t.Context(), logId); err != ErrSidecarClosed || second.calls != 1 {
		t.Fatalf("retired alias reached a stream: %v", err)
	}
	refuses(ErrSidecarClosed)
}
