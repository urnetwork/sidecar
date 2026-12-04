//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"
)

// An unlocked network and the underlying bytes, so the test can inspect what the key origin would store.
func newTestMemberPageSupportStore(t *testing.T) (SidecarStoreBackend, *SidecarInstance, Id) {
	t.Helper()
	backend := NewSidecarMemoryBackend()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	return backend, instance, networkId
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

func TestMemberPageSupportLogSealsOnlyThePageEvents(t *testing.T) {
	backend, instance, networkId := newTestMemberPageSupportStore(t)
	log := NewMemberPageSupportLog(nil, newSupportLogTestClock())
	t.Cleanup(log.Close)
	var writer SupportLogWriter = log
	if _, ok := writer.(*SupportLog); ok {
		t.Fatal("the page writer can supply a SupportClient bundle")
	}
	writer.Event(SupportLogCodeAppPageApprovalDecided)
	writer.Event(SupportLogCodeAppPageApprovalDecided, SupportLogFieldRequest(testSupportLogCanaryIds[0]))
	writer.Event(SupportLogCodeAppStarted, SupportLogFieldRelease(testSupportLogCanaryStrings[13]))
	log.ring.flush()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatalf("the unattached ring wrote %d files", len(entries))
	}
	if err := log.Start(instance.Store(&networkId)); err != nil {
		t.Fatal(err)
	}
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
	if err := log.Start(store); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		log.Event(SupportLogCodeAppPageApprovalDecided)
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
	log.Event(SupportLogCodeConfigMemberPageAdmissionFailed)
	log.Close()

	reopened := NewMemberPageSupportLog(settings, clock)
	t.Cleanup(reopened.Close)
	if err := reopened.Start(store); err != nil {
		t.Fatal(err)
	}
	if events := testSupportLogBundle(t, reopened.ring, nil).Document.Events; len(events) != 1 || events[0].Code != "member_page_admission_failed" {
		t.Fatalf("reopened ring has the wrong age window: %+v", events)
	}
	reopened.Event(SupportLogCodeAppPageApprovalRefused)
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
	log.Event(SupportLogCodeAppPageApprovalDecided)
	if err := log.Start(store); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("locked ring start: %v", err)
	}
	log.Close()
	if entries := testMemberPageSupportEntries(t, backend, networkId); len(entries) != 0 {
		t.Fatalf("a locked ring wrote %d files", len(entries))
	}
}
