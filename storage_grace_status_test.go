//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A downgrade's grace on a device (storage_grace_status.go; §20.7; owner decision 816; FS-136's device notices), on a
// fake clock: the fields follow the cached limits; an Owner's device raises a storage event once at each lead, 30, 7
// and 1 days before a lapse's end and 7 and 1 before a chosen downgrade's; a restart raises none again; a device away
// past several leads raises the newest alone; a device that is no Owner's raises none. Synthetic values only.

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testGraceDay = 24 * time.Hour

// An enrolled Sidecar over instance on clock, in a grace of kind ending at end.
func newTestGraceSidecar(t *testing.T, instance *SidecarInstance, sidecarId Id, clock Clock, kind string, end time.Time) *Sidecar {
	t.Helper()
	sidecar := newTestStorageSidecar(t, instance, sidecarId)
	sidecar.clock = clock
	sidecar.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity, Limits: map[string]int64{}, GraceKind: kind, GraceEndTime: &end}
	return sidecar
}

// The storage events whose state carries a grace.
func graceEvents(events *testStorageEvents) []*SidecarStorageState {
	graced := []*SidecarStorageState{}
	for _, state := range events.list() {
		if state.GraceKind != "" {
			graced = append(graced, state)
		}
	}
	return graced
}

func TestStorageGraceStatusFillsTheFields(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &testStorageClock{now: start}
	instance, _, _ := enrolledInstance(t)
	for _, c := range []struct {
		kind     string
		wantKind string
		end      time.Time
		warning  time.Time
	}{
		{kind: "lapse", wantKind: "lapse", end: start.Add(90 * testGraceDay), warning: start.Add(60 * testGraceDay)},
		{kind: "change", wantKind: "change", end: start.Add(90 * testGraceDay), warning: start.Add(60 * testGraceDay)},
		// a kind not known yet reads as a lapse (QD-1549)
		{kind: "", wantKind: "lapse", end: start.Add(90 * testGraceDay), warning: start.Add(60 * testGraceDay)},
		{kind: "chosen", wantKind: "chosen", end: start.Add(30 * testGraceDay), warning: start.Add(23 * testGraceDay)},
		{kind: "chosen", wantKind: "chosen", end: start.Add(3 * testGraceDay), warning: start.Add(2 * testGraceDay)},
		{kind: "chosen", wantKind: "chosen", end: start.Add(time.Hour)},
	} {
		sidecar := newTestGraceSidecar(t, instance, NewId(), clock, c.kind, c.end)
		status := NewStorageGraceStatus(sidecar, nil)
		state := sidecar.StorageStatus()
		if state.GraceKind != c.wantKind || !state.GraceEnd.Equal(c.end) || !state.GraceWarning.Equal(c.warning) {
			t.Errorf("%q to %v: %q %v %v", c.kind, c.end, state.GraceKind, state.GraceEnd, state.GraceWarning)
		}
		status.Close()
	}
	// outside a grace, nothing
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.clock = clock
	sidecar.storage.limits.limits = &QuotaLimits{Tier: "pro", Limits: map[string]int64{}}
	status := NewStorageGraceStatus(sidecar, func() bool { return true })
	defer status.Close()
	if state := sidecar.StorageStatus(); state.GraceKind != "" || !state.GraceEnd.IsZero() || !state.GraceWarning.IsZero() {
		t.Errorf("outside a grace: %+v", state)
	}
}

func TestStorageGraceStatusWarnsOncePerLead(t *testing.T) {
	for _, c := range []struct {
		kind  string
		grace time.Duration
		leads []time.Duration
	}{
		{kind: "lapse", grace: 90 * testGraceDay, leads: []time.Duration{30 * testGraceDay, 7 * testGraceDay, testGraceDay}},
		{kind: "change", grace: 90 * testGraceDay, leads: []time.Duration{30 * testGraceDay, 7 * testGraceDay, testGraceDay}},
		{kind: "chosen", grace: 30 * testGraceDay, leads: []time.Duration{7 * testGraceDay, testGraceDay}},
	} {
		start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		end := start.Add(c.grace)
		clock := &testStorageClock{now: start}
		instance, _, _ := enrolledInstance(t)
		sidecarId := NewId()
		sidecar := newTestGraceSidecar(t, instance, sidecarId, clock, c.kind, end)
		events := recordStorageEvents(sidecar)
		status := NewStorageGraceStatus(sidecar, func() bool { return true })
		if got := len(graceEvents(events)); got != 0 {
			t.Fatalf("%s: %d warnings before the first lead", c.kind, got)
		}
		for index, lead := range c.leads {
			clock.advance(end.Add(-lead).Sub(clock.Now()))
			if got := len(graceEvents(events)); got != index+1 {
				t.Fatalf("%s: %d warnings at lead %v, want %d", c.kind, got, lead, index+1)
			}
			// the same lead checked again raises nothing
			status.Check()
			if got := len(graceEvents(events)); got != index+1 {
				t.Fatalf("%s: %d warnings after a second check at lead %v", c.kind, got, lead)
			}
		}
		status.Close()

		// a restart over the same instance raises none again
		restarted := newTestGraceSidecar(t, instance, sidecarId, clock, c.kind, end)
		restartedEvents := recordStorageEvents(restarted)
		restartedStatus := NewStorageGraceStatus(restarted, func() bool { return true })
		if got := len(graceEvents(restartedEvents)); got != 0 {
			t.Fatalf("%s: a restart raised %d warnings", c.kind, got)
		}
		restartedStatus.Close()
	}
}

// A grace.notices that does not read, cut short, too long or of another version, holds back no warning: the one due is
// raised, and the file written then keeps a restart from raising it again.
func TestStorageGraceStatusWarnsPastNoticesItCannotRead(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(90 * testGraceDay)
	for _, content := range []string{
		"",
		`{"version":1,"keys":["a`,
		`{"version":2,"keys":[]}`,
		`{"version":1,"keys":["` + strings.Repeat("a", storageGraceNoticesMaxByteCount) + `"]}`,
	} {
		clock := &testStorageClock{now: end.Add(-6 * testGraceDay)}
		instance, _, _ := enrolledInstance(t)
		sidecarId := NewId()
		sidecar := newTestGraceSidecar(t, instance, sidecarId, clock, "lapse", end)
		store, _, err := sidecar.storageStateStore()
		if err != nil {
			t.Fatal(err)
		}
		writer, err := store.Create(storageGraceNoticesFileName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		writer.Close()
		for run, want := range []int{1, 0} {
			if 0 < run {
				sidecar = newTestGraceSidecar(t, instance, sidecarId, clock, "lapse", end)
			}
			events := recordStorageEvents(sidecar)
			status := NewStorageGraceStatus(sidecar, func() bool { return true })
			status.Check()
			if got := len(graceEvents(events)); got != want {
				t.Errorf("notices of %d bytes, start %d: %d warnings, want %d", len(content), run, got, want)
			}
			status.Close()
		}
	}
}

// A store whose disk has no room while full: no new file is made, and those there read.
type testFullDiskBackend struct {
	SidecarStoreBackend
	full atomic.Bool
}

func (self *testFullDiskBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	if self.full.Load() {
		return nil, errors.New("no space left on device")
	}
	return self.SidecarStoreBackend.CreateTemp()
}

// On a disk with no room the warning is raised all the same, once by a running device, since the copies it warns of are
// deleted at the grace's end whether or not it was kept. Once there is room it is kept, and a restart raises none.
func TestStorageGraceStatusWarnsThoughItCannotKeepTheNotice(t *testing.T) {
	end := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	clock := &testStorageClock{now: end.Add(-6 * testGraceDay)}
	backend := &testFullDiskBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	sidecarId := NewId()
	isOwner := func() bool { return true }
	sidecar := newTestGraceSidecar(t, instance, sidecarId, clock, "lapse", end)
	events := recordStorageEvents(sidecar)
	backend.full.Store(true)
	status := NewStorageGraceStatus(sidecar, isOwner)
	status.Check()
	if got := len(graceEvents(events)); got != 1 {
		t.Fatalf("%d warnings on a full disk, want 1", got)
	}
	backend.full.Store(false)
	status.Check()
	status.Close()
	if got := len(graceEvents(events)); got != 1 {
		t.Errorf("%d warnings once there is room, want 1", got)
	}
	restarted := newTestGraceSidecar(t, instance, sidecarId, clock, "lapse", end)
	restartedEvents := recordStorageEvents(restarted)
	NewStorageGraceStatus(restarted, isOwner).Close()
	if got := len(graceEvents(restartedEvents)); got != 0 {
		t.Errorf("%d warnings after a restart, want 0", got)
	}
}

func TestStorageGraceStatusAwayPastLeadsRaisesTheNewest(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(90 * testGraceDay)
	// started 3 days before the end: the 30- and 7-day leads passed while away
	clock := &testStorageClock{now: end.Add(-3 * testGraceDay)}
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestGraceSidecar(t, instance, NewId(), clock, "lapse", end)
	events := recordStorageEvents(sidecar)
	status := NewStorageGraceStatus(sidecar, func() bool { return true })
	defer status.Close()
	if got := len(graceEvents(events)); got != 1 {
		t.Fatalf("%d warnings, want the 7-day one alone", got)
	}
	clock.advance(2 * testGraceDay)
	if got := len(graceEvents(events)); got != 2 {
		t.Fatalf("%d warnings after the 1-day lead, want 2", got)
	}
	// past the end, nothing more
	clock.advance(2 * testGraceDay)
	status.Check()
	if got := len(graceEvents(events)); got != 2 {
		t.Fatalf("%d warnings past the end", got)
	}
}

func TestStorageGraceStatusOnlyOnAnOwnersDevice(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(30 * testGraceDay)
	clock := &testStorageClock{now: start}
	instance, _, _ := enrolledInstance(t)
	for _, isOwner := range []func() bool{nil, func() bool { return false }} {
		sidecar := newTestGraceSidecar(t, instance, NewId(), clock, "chosen", end)
		events := recordStorageEvents(sidecar)
		status := NewStorageGraceStatus(sidecar, isOwner)
		clock.advance(end.Add(-testGraceDay).Sub(clock.Now()))
		if got := len(graceEvents(events)); got != 0 {
			t.Errorf("%d warnings on a device that is no Owner's", got)
		}
		// the fields still show
		if state := sidecar.StorageStatus(); state.GraceKind != "chosen" || !state.GraceEnd.Equal(end) {
			t.Errorf("fields %+v", state)
		}
		status.Close()
		clock = &testStorageClock{now: start}
	}
}

// GraceReason follows api's answer with its grace: payment_failed in a lapse it came with, "" once an answer names none,
// for a grace of another kind, and with no grace at all.
func TestStorageGraceStatusNamesAFailedPayment(t *testing.T) {
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := &testStorageClock{now: start}
	instance, _, _ := enrolledInstance(t)
	end := start.Add(90 * testGraceDay)
	sidecar := newTestGraceSidecar(t, instance, NewId(), clock, StorageGraceKindLapse, end)
	status := NewStorageGraceStatus(sidecar, nil)
	defer status.Close()
	graced := func(kind string) *QuotaLimits {
		return &QuotaLimits{Tier: storageTierCommunity, Limits: map[string]int64{}, GraceKind: kind, GraceEndTime: &end}
	}
	networkId := sidecar.enrolledNetworkId()
	for _, c := range []struct {
		limits *QuotaLimits
		reason string
		want   string
	}{
		{limits: graced(StorageGraceKindLapse), reason: StorageGraceReasonPaymentFailed, want: StorageGraceReasonPaymentFailed},
		{limits: graced(StorageGraceKindLapse), reason: "", want: ""},
		{limits: graced(StorageGraceKindChosen), reason: StorageGraceReasonPaymentFailed, want: ""},
		{limits: graced(StorageGraceKindChange), reason: StorageGraceReasonPaymentFailed, want: ""},
		{limits: &QuotaLimits{Tier: storageTierTeam, Limits: map[string]int64{}}, reason: StorageGraceReasonPaymentFailed, want: ""},
	} {
		sidecar.setNetworkStorageLimitsWithReason(networkId, c.limits, c.reason)
		state := sidecar.StorageStatus()
		if state.GraceReason != c.want || state.GraceKind != c.limits.GraceKind {
			t.Errorf("%q with %q: the status reads %q with %q", c.limits.GraceKind, c.reason, state.GraceKind, state.GraceReason)
		}
	}
}
