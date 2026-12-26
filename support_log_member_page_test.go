//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An unlocked network and the underlying bytes, so the test can inspect what the key origin would store.
func newTestMemberPageSupportStore(t *testing.T) (SidecarStoreBackend, *SidecarInstance, Id) {
	t.Helper()
	backend := NewSidecarMemoryBackend()
	instance, networkId := newTestMemberPageSupportInstance(t, backend)
	return backend, instance, networkId
}

// Opens the test's keychain on the supplied medium.
func newTestMemberPageSupportInstance(t *testing.T, backend SidecarStoreBackend) (*SidecarInstance, Id) {
	t.Helper()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	return instance, networkId
}

// The support files and their sealed byte counts at the backing medium.
func testMemberPageSupportEntries(t *testing.T, backend SidecarStoreBackend, networkId Id) []SidecarStoreEntry {
	t.Helper()
	entries, err := backend.List(networkDirectoryPath(networkId) + "/" + supportLogDirectoryName + "/")
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// Latches the test's open keychain and drives the writer without waiting for a timer.
func attachTestMemberPageSupportLog(t *testing.T, log *MemberPageSupportLog, store SidecarStore) {
	t.Helper()
	attach := log.PrepareAttach(store)
	if attach == nil {
		t.Fatal("the fixture has no open keychain")
	}
	attach()
	log.ring.flush()
}

func TestMemberPageSupportLogSealsOnlyThePageEvents(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	log := NewMemberPageSupportLog(nil, newSupportLogTestClock())
	t.Cleanup(log.Close)
	writer := log.Writer()
	if reflect.TypeOf(writer).NumMethod() != 1 {
		t.Fatal("the page writer exposes methods beside Event")
	}
	writer.Event(SupportLogCodeAppPageApprovalDecided)
	writer.Event(SupportLogCodeAppPageApprovalDecided, SupportLogFieldRequest(testSupportLogCanaryIds[0]))
	writer.Event(SupportLogCodeAppStarted, SupportLogFieldRelease(testSupportLogCanaryStrings[13]))
	log.ring.flush()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatalf("the unattached ring wrote %d files", len(entries))
	}
	attachTestMemberPageSupportLog(t, log, instance.Store(&networkId))
	document := testSupportLogBundle(t, log.ring, nil).Document
	if len(document.Events) != 1 || document.Events[0].Code != "page_approval_decided" || len(document.Events[0].Fields) != 0 {
		t.Fatalf("the ring persisted records outside its field-free scope: %+v", document.Events)
	}

	driveMemberPageAdmissionSupportLog(t, log.ring)
	drivePageApprovalSupportLog(t, log.ring)
	document = testSupportLogBundle(t, log.ring, nil).Document
	if len(testSupportLogEvents(document, "config.member_page_admission_confirmed")) != 1 ||
		len(testSupportLogEvents(document, "app.page_approval_decided")) != 2 {
		t.Fatal("the page decision and admission fixtures did not reach the sealed ring")
	}
	for _, event := range document.Events {
		if len(event.Fields) != 0 {
			t.Errorf("persisted fields on %s.%s", event.Component, event.Code)
		}
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range testSupportLogCanaryFindings("page bundle", encoded) {
		t.Error(finding)
	}
	entries := testMemberPageSupportEntries(t, backend, networkId)
	if len(entries) == 0 {
		t.Fatal("the ring did not persist any sealed segment")
	}
	for _, entry := range entries {
		file, err := backend.Open(entry.Name)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(file)
		file.Close()
		if err != nil || !bytes.HasPrefix(raw, []byte(storeLogMagic)) || bytes.Contains(raw, []byte(supportLogSegmentMagic)) {
			t.Fatalf("the segment did not use sealed log storage: %v", err)
		}
		for _, finding := range testSupportLogCanaryFindings("sealed page ring", raw) {
			t.Error(finding)
		}
	}
}

func TestMemberPageSupportLogReopensWithinBoundsAndCannotRestoreWipedState(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	store := instance.Store(&networkId)
	settings := DefaultSupportSettings()
	settings.RingMaxAge = time.Hour
	settings.SegmentMaxAge = time.Minute
	settings.RingMaxByteCount = 220
	clock := newSupportLogTestClock()
	log := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(log.Close)
	attachTestMemberPageSupportLog(t, log, store)
	for range 6 {
		log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
		log.ring.flush()
		var byteCount int64
		for _, entry := range testMemberPageSupportEntries(t, backend, networkId) {
			byteCount += entry.ByteCount
		}
		if byteCount == 0 || settings.RingMaxByteCount < byteCount {
			t.Fatalf("sealed ring size %d, limit %d", byteCount, settings.RingMaxByteCount)
		}
		clock.advance(time.Minute)
	}
	if events := testSupportLogBundle(t, log.ring, nil).Document.Events; len(events) == 0 || 6 <= len(events) {
		t.Fatalf("size pruning retained %d events", len(events))
	}
	clock.advance(2 * time.Hour)
	log.Writer().Event(SupportLogCodeConfigMemberPageAdmissionFailed)
	log.Close()

	reopened := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(reopened.Close)
	attachTestMemberPageSupportLog(t, reopened, store)
	if events := testSupportLogBundle(t, reopened.ring, nil).Document.Events; len(events) != 1 || events[0].Code != "member_page_admission_failed" {
		t.Fatalf("reopened ring has the wrong age window: %+v", events)
	}
	reopened.Writer().Event(SupportLogCodeAppPageApprovalRefused)
	if err := instance.forgetNetwork(networkId); err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatalf("the closing ring recreated %d files after network wipe", len(entries))
	}
}

func TestMemberPageSupportLogLeavesLockedStorageUntouched(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	store := instance.Store(&networkId)
	instance.Lock()
	log := NewMemberPageSupportLog(nil, newSupportLogTestClock())
	t.Cleanup(log.Close)
	log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	if attach := log.PrepareAttach(store); attach != nil {
		t.Fatal("the locked store supplied a keychain")
	}
	log.Close()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatalf("a locked ring wrote %d files", len(entries))
	}
}

// The first inventory read fails. The next may proceed against the same keychain.
type testMemberPageSupportFailingListBackend struct {
	SidecarStoreBackend
	attempts atomic.Int64
}

func (self *testMemberPageSupportFailingListBackend) List(prefix string) ([]SidecarStoreEntry, error) {
	if strings.HasSuffix(prefix, "/"+supportLogDirectoryName+"/") && self.attempts.Add(1) == 1 {
		return nil, ErrSidecarStoreFailed
	}
	return self.SidecarStoreBackend.List(prefix)
}

func TestMemberPageSupportLogRetriesAttachmentAtTheWriterCadence(t *testing.T) {
	backend := &testMemberPageSupportFailingListBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance, networkId := newTestMemberPageSupportInstance(t, backend)
	clock := newSupportLogTestClock()
	settings := DefaultSupportSettings()
	log := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(log.Close)
	log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	instance.lastUseMillis.Store(0)
	attachTestMemberPageSupportLog(t, log, instance.Store(&networkId))
	log.ring.flush()
	if attempts := backend.attempts.Load(); attempts != 1 {
		t.Fatalf("retried %d times before the writer cadence", attempts)
	}
	if instance.lastUseMillis.Load() != 0 {
		t.Fatal("an automatic inventory retry postponed keychain auto-lock")
	}
	clock.advance(settings.FlushInterval)
	log.ring.flush()
	if attempts := backend.attempts.Load(); attempts != 2 {
		t.Fatalf("the writer did not retry the verified attachment: %d attempts", attempts)
	}
	document := testSupportLogBundle(t, log.ring, nil).Document
	if len(testSupportLogEvents(document, "app.page_approval_decided")) != 1 {
		t.Fatal("the queued decision did not reach the recovered store")
	}
}

func TestMemberPageSupportLogDropsExpiredQueuedEventsOnAttachmentRecovery(t *testing.T) {
	backend := &testMemberPageSupportFailingListBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance, networkId := newTestMemberPageSupportInstance(t, backend)
	clock := newSupportLogTestClock()
	settings := DefaultSupportSettings()
	settings.FlushInterval = 2 * time.Second
	log := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(log.Close)
	writer := log.Writer()
	writer.Event(SupportLogCodeAppPageApprovalRefused)
	attachTestMemberPageSupportLog(t, log, instance.Store(&networkId))
	clock.advance(time.Second)
	cutoff := clock.Now().Unix()
	writer.Event(SupportLogCodeConfigMemberPageAdmissionConfirmed)
	clock.advance(-time.Second)
	writer.Event(SupportLogCodeAppPageApprovalFailed)
	clock.advance(settings.RingMaxAge + time.Second)
	writer.Event(SupportLogCodeAppPageApprovalDecided)
	log.Close()

	log.ring.fileLock.Lock()
	defer log.ring.fileLock.Unlock()
	if len(log.ring.segments) != 1 || backend.attempts.Load() != 2 {
		t.Fatal("the fixture did not recover its attachment and write one sealed segment")
	}
	records, unreadable := log.ring.readSegmentWithFileLock(log.ring.segments[0])
	if unreadable != 0 || len(records) != 2 ||
		records[0].code != SupportLogCodeConfigMemberPageAdmissionConfirmed || records[0].t != cutoff ||
		records[1].code != SupportLogCodeAppPageApprovalDecided || records[1].t != clock.Now().Unix() {
		t.Fatal("the sealed segment did not contain exactly the events inside the retention window")
	}
}

func TestMemberPageSupportLogCloseDrainsAnUnscheduledAttachment(t *testing.T) {
	_, instance, networkId := newTestMemberPageSupportStore(t)
	log := NewMemberPageSupportLog(nil, newSupportLogTestClock())
	attach := log.PrepareAttach(instance.Store(&networkId))
	if attach == nil {
		t.Fatal("the fixture has no open keychain")
	}

	log.ring.fileLock.Lock()
	attach()
	log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	done := make(chan struct{})
	go func() {
		log.Close()
		close(done)
	}()
	<-log.ring.ctx.Done()
	log.ring.fileLock.Unlock()
	<-done
	if document := testSupportLogBundle(t, log.ring, nil).Document; len(testSupportLogEvents(document, "app.page_approval_decided")) != 1 {
		t.Fatal("explicit close overtook a verified attachment and lost the buffered decision")
	}
}

func TestMemberPageSupportLogCloseRetriesAFailedAttachment(t *testing.T) {
	backend := &testMemberPageSupportFailingListBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance, networkId := newTestMemberPageSupportInstance(t, backend)
	log := NewMemberPageSupportLog(nil, newSupportLogTestClock())
	log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	attachTestMemberPageSupportLog(t, log, instance.Store(&networkId))
	log.Close()
	if backend.attempts.Load() != 2 || len(testSupportLogEvents(testSupportLogBundle(t, log.ring, nil).Document, "app.page_approval_decided")) != 1 {
		t.Fatal("explicit close did not retry a failed attachment before draining")
	}
}

func TestMemberPageSupportLogKeepsOldEventsOutOfAReplacementKeychain(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	store := instance.Store(&networkId)
	clock := newSupportLogTestClock()
	old := NewMemberPageSupportLog(nil, clock)
	t.Cleanup(old.Close)
	attachTestMemberPageSupportLog(t, old, store)
	old.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	old.ring.flush()

	deferred := NewMemberPageSupportLog(nil, clock)
	t.Cleanup(deferred.Close)
	attachOld := deferred.PrepareAttach(store)
	if attachOld == nil {
		t.Fatal("the original keychain did not stand")
	}
	deferred.Writer().Event(SupportLogCodeAppPageApprovalRefused)

	var fresh *MemberPageSupportLog
	var before map[string][]byte
	func() {
		old.ring.fileLock.Lock()
		defer old.ring.fileLock.Unlock()
		old.Writer().Event(SupportLogCodeAppPageApprovalRefused)
		if err := instance.forgetNetwork(networkId); err != nil {
			t.Fatal(err)
		}
		if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
			t.Fatal("the original ring survived its network wipe")
		}
		if _, err := instance.createKeychain(networkId); err != nil {
			t.Fatal(err)
		}
		fresh = NewMemberPageSupportLog(nil, clock)
		t.Cleanup(fresh.Close)
		attachTestMemberPageSupportLog(t, fresh, store)
		fresh.Writer().Event(SupportLogCodeConfigMemberPageAdmissionConfirmed)
		fresh.ring.flush()
		before = backendSnapshot(t, backend)
	}()
	attachOld()
	old.Close()
	deferred.Close()
	if !maps.EqualFunc(before, backendSnapshot(t, backend), bytes.Equal) {
		t.Fatal("an old writer changed the replacement's backing bytes")
	}
	if document := testSupportLogBundle(t, fresh.ring, nil).Document; len(document.Events) != 1 || document.Events[0].Code != "member_page_admission_confirmed" {
		t.Fatal("an old event reached the replacement ring")
	}
}

func TestMemberPageSupportLogPrunesTheLastSegmentWhenIdle(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	clock := newSupportLogTestClock()
	settings := DefaultSupportSettings()
	log := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(log.Close)
	attachTestMemberPageSupportLog(t, log, instance.Store(&networkId))
	log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	log.ring.flush()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 1 {
		t.Fatalf("the fixture wrote %d segments", len(entries))
	}
	instance.lastUseMillis.Store(0)
	clock.advance(settings.RingMaxAge + settings.SegmentMaxAge)
	log.ring.flush()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatal("an idle flush kept the last expired segment on the backing medium")
	}
	if instance.lastUseMillis.Load() != 0 {
		t.Fatal("automatic segment expiry postponed keychain auto-lock")
	}
}

func TestMemberPageSupportLogPrunesASingleSegmentPastANewByteCap(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	store := instance.Store(&networkId)
	clock := newSupportLogTestClock()
	log := NewMemberPageSupportLog(nil, clock)
	log.Writer().Event(SupportLogCodeAppPageApprovalDecided)
	attachTestMemberPageSupportLog(t, log, store)
	log.Close()
	entries := testMemberPageSupportEntries(t, backend, networkId)
	if len(entries) != 1 || entries[0].ByteCount <= 1 {
		t.Fatalf("unexpected sealed fixture inventory: %+v", entries)
	}
	settings := DefaultSupportSettings()
	settings.RingMaxByteCount = entries[0].ByteCount - 1
	reopened := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(reopened.Close)
	attachTestMemberPageSupportLog(t, reopened, store)
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatal("the reopened ring kept a sealed segment above its byte cap")
	}
}

// A page's own support client makes its bundle from the page's ring, as the message being written would carry it. What
// the page hands to its host and components stays a writer.
func TestMemberPageSupportClientReadsThePageRing(t *testing.T) {
	log := NewMemberPageSupportLog(nil, newSupportLogTestClock())
	t.Cleanup(log.Close)
	sidecar := newTestSidecar(t)
	sidecar.settings.SupportLog = log.Writer()
	client, err := newSidecarSupportClient(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if client.log != log.ring {
		t.Fatal("the page's support client has no log to make a bundle from")
	}
	if _, reads := sidecar.settings.SupportLog.(*SupportLog); reads {
		t.Fatal("the page hands its ring to every component")
	}
}
