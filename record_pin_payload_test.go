//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// A writer-only assembly, one canonical record store and one private
// reader. Never expose this incomplete record through the public cache.
func testPinPayload(t *testing.T, mode StorageMode) (*Sidecar, *recordPayloadGeneration, *testPayloadArchiveStreams, *testPayloadArchiveAuth) {
	t.Helper()
	return testPinPayloadWithLimits(t, mode, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
}

func testPinPayloadWithLimits(t *testing.T, mode StorageMode, limits recordPayloadArchiveLimits) (*Sidecar, *recordPayloadGeneration, *testPayloadArchiveStreams, *testPayloadArchiveAuth) {
	t.Helper()
	unused, streams, auth := testPayloadArchiveOwner(t, limits)
	disk := unused.reader.store.(*sealedStore)
	if err := unused.close(); err != nil {
		t.Fatal(err)
	}
	writer := streams.world.writerId
	host := &Sidecar{
		instance: disk.instance, networkId: disk.networkId, ctx: t.Context(), done: make(chan struct{}),
		settings: DefaultSidecarSettings(), log: NewNoopLogger(),
		identity: &SidecarIdentity{NetworkId: *disk.networkId, SidecarId: writer},
	}
	tracker := host.storeTracker()
	tracker.inUse = StorageStoreRef{Mode: mode, HolderId: &writer}
	tracker.initialized = true
	store, err := host.LocalStore().Directory(recordComponentName, recordComponentName)
	if err != nil {
		t.Fatal(err)
	}
	record := &SidecarRecord{writer: newRecordWriter(&SidecarRecordArgs{
		SidecarId: writer, Store: store, Streams: streams, Settings: defaultSidecarRecordSettings(),
		Auth: func() RecordAuthView { return auth }, Clock: testPayloadArchiveClock{},
	})}
	g, err := newRecordPayloadRetention(record, unused.logId, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		host.closeRecordPinSession()
		if err := g.close(); err != nil {
			t.Error(err)
		}
	})
	host.records.stateLock.Lock()
	defer host.records.stateLock.Unlock()
	copyId := *disk.networkId
	if _, err := g.newPinSessionWithLock(host, &copyId); err != ErrSidecarClosed {
		t.Fatalf("accepted a stale enrollment: %v", err)
	}
	host.records.record = record
	if _, err := g.newPinSessionWithLock(host, disk.networkId); err != errRecordPayloadMode {
		t.Fatalf("adopted a cached reader: %v", err)
	}
	host.records.record = nil
	session, err := g.newPinSessionWithLock(host, disk.networkId)
	if err != nil {
		t.Fatal(err)
	}
	host.records.pinSession = session
	if g.reader != record.reader || g.reader.pinSession != session || g.pinHost != session || g.pinHost.payload != g {
		t.Fatal("pin session and archive have different owners")
	}
	if _, err := g.newPinSessionWithLock(host, disk.networkId); err != errRecordPayloadMode {
		t.Fatalf("second binding: %v", err)
	}
	return host, g, streams, auth
}

func testPinPayloadVersion(t *testing.T, reader *RecordReader, id Id, version uint64) {
	t.Helper()
	pins, err := readRecordPins(reader.chain, id)
	if err != nil || pins.streamVersions[reader.sidecarId] != version {
		t.Fatalf("missing durable version %d: %v", version, err)
	}
}

// A failed policy read leaves no durable first pin. The unchanged
// retry must still write, mark, and reuse the verified stream prefix.
func TestRecordPinPayloadRetry(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		func(t *testing.T) {
			t.Logf("case %v", string(mode))
			host, g, streams, auth := testPinPayload(t, mode)
			reader, id := g.reader, g.logId
			log := reader.readLog(id)
			if err := reader.Sync(t.Context(), id); err != errRecordPayloadMode {
				t.Fatalf("ordinary sync on a reserved reader: %v", err)
			}
			if err := reader.syncLog(t.Context(), id, &recordPayloadSink{log: log}); err != errRecordPayloadMode {
				t.Fatalf("foreign sink on a bound reader: %v", err)
			}
			fault := errors.New("sealed policy unavailable")
			var broken *testInlineStore
			streams.arm = func() {
				blob := g.rows[3].committed
				broken = &testInlineStore{SidecarStore: blob.store, fault: fault}
				blob.store = broken
			}
			if err := g.sync(t.Context()); !errors.Is(err, fault) || auth.decisions != 0 || log.complete ||
				!g.archive.pending || g.published || (log.pinIndex == nil) != (mode == StorageModeHosted) {
				t.Fatalf("partial publication: %v", err)
			}
			if files, err := reader.store.List(recordPinName(id)); err != nil || len(files) != 0 {
				t.Fatalf("prepared only part of policy but raised pins: %v", err)
			}
			streams.arm, broken.fault = nil, nil
			if err := g.sync(t.Context()); err != nil || !log.complete || auth.decisions != 1 {
				t.Fatalf("unchanged retry: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 1)
			if mode == StorageModeIsland {
				host.storeTracker().inUse.Mode = StorageModeHosted
			} else {
				host.storeTracker().inUse.Mode = StorageModeNetwork
			}
			streams.version = 2
			store := reader.chain.store
			late := errors.New("durability unconfirmed")
			reader.chain.store = &pinLateFailure{SidecarStore: store, fault: late}
			err := g.sync(t.Context())
			reader.chain.store = store
			if !errors.Is(err, late) || log.complete || auth.decisions != 1 || !g.archive.pending ||
				(log.pinIndex == nil) != (mode == StorageModeIsland) {
				t.Fatalf("mode conversion or failed commit: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 2)
			version, err := reader.pinnedVersion(log, reader.sidecarId)
			if err != nil || version != 1 {
				t.Fatalf("installed failed candidate %d: %v", version, err)
			}
			if err := g.sync(t.Context()); err != nil || !log.complete || g.archive.pending || auth.decisions != 3 ||
				!slices.Equal(streams.after, []uint64{0, 1}) {
				t.Fatalf("lost prefix or repeated a policy: %v, %v", streams.after, err)
			}
			testPinPayloadVersion(t, reader, id, 2)
			version, err = reader.pinnedVersion(log, reader.sidecarId)
			if err != nil || version != 2 {
				t.Fatalf("missing warm candidate %d: %v", version, err)
			}
		}(t)
	}
}

// A regression must not wait for the full suite timeout.
func testPinPayloadStop(t *testing.T, host *Sidecar) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		host.closeRecordPinSession()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waited for its own callback")
	}
}

func TestRecordPinPayloadObserverClose(t *testing.T) {
	host, g, _, auth := testPinPayload(t, StorageModeNetwork)
	reader, id, store := g.reader, g.logId, g.store
	log, session, retention := reader.readLog(id), g.pinHost, g.archive.retention
	auth.onPolicy = func() {
		if !g.published || !log.complete || log.pinIndex == nil {
			t.Fatal("observer ran before archive commitment")
		}
		testPinPayloadVersion(t, reader, id, 1)
		testPinPayloadStop(t, host)
		if files, err := session.scratch.List(""); err != nil || len(files) != 0 {
			t.Fatalf("session retained %d scratch files: %v", len(files), err)
		}
		if _, err := store.Create("late"); err != ErrSidecarClosed {
			t.Fatalf("late scratch create: %v", err)
		}
	}
	if err := testPayloadTickLog(t, retention, id); err != ErrBlobClosed {
		t.Fatalf("retired observer scheduled a pass: %v", err)
	}
	if err := g.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if auth.decisions != 1 || !log.complete || log.ordered[1].State != RecordEntryArchived ||
		len(retention.logDueTimes) != 0 || host.records.pinSession != nil || g.reader != nil {
		t.Fatal("wrong commit, schedule or release after observer retirement")
	}
	if err := reader.Sync(t.Context(), id); err != ErrSidecarClosed {
		t.Fatalf("retired alias: %v", err)
	}
}

// A pinned writer absent from the stream triggers an alarm before
// either commit. A new enrollment may have the very same network id.
func TestRecordPinPayloadDetach(t *testing.T) {
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeHosted} {
		func(t *testing.T) {
			t.Logf("case %v", string(mode))
			host, g, _, auth := testPinPayload(t, mode)
			reader, id := g.reader, g.logId
			log := reader.readLog(id)
			missing := NewId()
			pins := &recordPins{writerHeads: map[Id]RecordChainHead{missing: {Seq: 5}}}
			if err := writeRecordPins(reader.chain, id, pins); err != nil {
				t.Fatal(err)
			}
			detached := false
			reader.alarm = func(alarm *RecordAlarm) {
				if alarm.Reason == SidecarRecordAlarmChainGap {
					detached = true
					host.stateLock.Lock()
					replacement := *host.networkId
					host.networkId = &replacement
					host.stateLock.Unlock()
				}
			}
			if err := g.sync(t.Context()); !errors.Is(err, ErrSidecarClosed) || !detached || log.complete ||
				g.published || auth.decisions != 0 {
				t.Fatalf("detach admission: %v", err)
			}
			testPinPayloadVersion(t, reader, id, 0)
			if err := reader.Sync(t.Context(), id); err != ErrSidecarClosed {
				t.Fatalf("stale reader accepted a new enrollment: %v", err)
			}
			host.closeRecordPinSession()
			if err := g.wait(t.Context()); err != nil {
				t.Fatal(err)
			}
		}(t)
	}
}

// BlobReader may have another header in memory, but holds no local
// file across the visitor. Retirement invalidates even a cache hit.
func TestRecordPinPayloadVisitorClose(t *testing.T) {
	host, g, _, _ := testPinPayload(t, StorageModeHosted)
	g.reader.settings.ReadBodyByteCount = 1
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	ref := &g.rows[0]
	if ref.inline || ref.inner == nil || ref.inner.Size() < 3 {
		t.Fatal("missing streamed body")
	}
	// The underlying sealed chunk is already closed. Its bytes have
	// arrived, but the outer borrowed read has not returned them yet.
	ref.inner = &testPayloadArchiveBody{BlobSource: ref.inner, after: func(n int) (int, error) {
		if n != 3 {
			t.Fatalf("short local frame: %d", n)
		}
		testPinPayloadStop(t, host)
		return n - 1, errors.New("late short read")
	}}
	visited := 0
	err := g.walk(t.Context(), nil, 1<<20, func(value *recordPayloadValue) (bool, error) {
		visited++
		if value.BodyBlob == nil {
			t.Fatal("visitor has no borrowed body")
		}
		p := [3]byte{1, 2, 3}
		if n, err := value.BodyBlob.ReadAt(p[:], 0); n != 0 || err != ErrBlobClosed || p != ([3]byte{}) {
			t.Fatalf("retiring body returned bytes: %d, %v", n, err)
		}
		if !g.revoked() {
			t.Fatal("lease still current after shutdown")
		}
		return true, nil
	})
	if !errors.Is(err, errRecordPayloadBusy) || visited != 1 {
		t.Fatalf("visits after retirement: %d, %v", visited, err)
	}
	if err := g.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}
