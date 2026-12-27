//go:build !ios_extension && !sidecar_http && !js

// Whose word a history rewrite takes, and what it reads again (DESIGN-COMPUTE §37.6 and §37.9; RECORD.md section 6.4),
// over the share tests' world. Every value is made up.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device's streams whose next push first lets something else happen.
type testShareMeanwhile struct {
	sidecar.RecordStreams
	stateLock sync.Mutex
	next      func()
}

// Has do run just before this device's next push.
func (self *testShareMeanwhile) before(do func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.next = do
}

// See sidecar.RecordStreams.
func (self *testShareMeanwhile) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	self.stateLock.Lock()
	next := self.next
	self.next = nil
	self.stateLock.Unlock()
	if next != nil {
		next()
	}
	return self.RecordStreams.Append(ctx, repoId, push)
}

// Puts a testShareMeanwhile under device's streams.
func (self *testShareDevice) meanwhile() *testShareMeanwhile {
	held := &testShareMeanwhile{RecordStreams: self.tap.RecordStreams}
	self.tap.RecordStreams = held
	return held
}

// Only a device that may erase in the vault can replace an entry of it. A replacement another of the person's devices
// writes hides nothing, no admin's device finishes the erasure it names, and what such a device says of a scan counts
// for nothing.
func TestRedactionTakesOnlyAnAdminsReplacement(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	if err := laptop.list.JoinKeysForTest(phone.list); err != nil {
		t.Fatal(err)
	}
	notes := laptop.write(testRecordNote(nil, "the plan stands"), testRecordNote(nil, "the violet key"))
	body, err := proto.Marshal(&protocol.CoordinationBody{Text: "the plan fell"})
	if err != nil {
		t.Fatal(err)
	}
	phone.write(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindRedacted, Source: sidecar.RecordSourceApprover, LogId: &world.vaultId, NoSession: true,
		Body: &protocol.RedactedBody{
			Original:     &protocol.ContentRef{RepoId: world.vaultId.Bytes(), ObjectId: notes[0].EntryId.Bytes(), Commitment: notes[0].Commitment[:]},
			OriginalKind: uint32(sidecar.RecordKindNote), Body: body, ErasureId: sidecar.NewId().Bytes(),
		},
	})
	phone.redact("violet key")
	phone.step()
	decisionId := world.decisions(phone.sidecarId)[0].header.GetEntryId()
	phone.write(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindRedactionConfirm, Source: sidecar.RecordSourceObserved, LogId: &world.vaultId, NoSession: true,
		Body: &protocol.RedactionConfirmBody{Sweeps: []*protocol.RedactionSweep{{DecisionId: decisionId, PlaceCount: 900}}},
	})
	// long past the time in which the phone would have finished it itself
	world.clock.Advance(2 * sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	testShareSettle(5, laptop, phone)
	for _, device := range []*testShareDevice{laptop, phone} {
		if entry := device.shown(notes[0].EntryId); entry.State != sidecar.RecordEntryLive || testShareNote(t, entry) != "the plan stands" {
			t.Fatalf("an entry another device may not erase reads %s", entry.State)
		}
		if progress := device.progress(); !progress.Done || progress.Text() != "Redacted from 1 place on 2 devices" {
			t.Fatalf("the redaction ends as %+v", progress)
		}
	}
	for _, erasure := range world.requireGone("violet key", laptop, phone) {
		for _, id := range erasure.GetEntryIds() {
			if sidecar.Id(id) == notes[0].EntryId {
				t.Fatal("an admin's device erased the entry for one that may not")
			}
		}
	}
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
}

// A device that comes to the person's after the vault's authorization log moved its base holds no state from when the
// earlier entries were pushed. It takes what the person decided before, shows what was rewritten with its markers, and
// says so, so the redactions of before end on it as on the others. What a device removed since had written is not
// judged there.
func TestRedactionReachesADeviceFromAfterTheLogsBase(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	ref := laptop.write(testRecordNote(nil, "the violet key"))[0]
	laptop.redact("violet key")
	testShareSettle(5, laptop, phone)
	if progress := laptop.progress(); !progress.Done {
		t.Fatalf("on the two devices: %+v", progress)
	}

	tablet := world.shareDevice(3, nil)
	world.auth.RetainFrom(world.auth.Tip().Pin().GetVersion())
	if err := tablet.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	testShareSettle(5, tablet, laptop, phone)
	tablet.entry(sidecar.RedactionStateRedact)
	if entry := tablet.shown(ref.EntryId); entry.State != sidecar.RecordEntryRedacted || !strings.Contains(testShareNote(t, entry), "[REDACTED:redact:") {
		t.Fatalf("the new device reads the entry as %s", entry.State)
	}
	for _, device := range []*testShareDevice{tablet, laptop, phone} {
		if progress := device.progress(); !progress.Done || progress.Text() != "Redacted from 1 place on 3 devices" {
			t.Fatalf("with the new device: %+v", progress)
		}
	}
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice, tablet.testRecordDevice)
}

// A person who removes the device they decided on keeps what they decided. The devices that are left write it again, so
// one that joins later, and can judge no word of the removed one's, follows it too, and the redaction ends on them all.
func TestRedactionOutlivesTheDeviceThatDecided(t *testing.T) {
	world := newTestRecordWorld(t)
	old, phone, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil), world.shareDevice(3, nil)
	world.admit(old.testRecordDevice)
	world.admit(desktop.testRecordDevice)
	for _, device := range []*testShareDevice{phone, desktop} {
		if err := device.list.JoinKeysForTest(old.list); err != nil {
			t.Fatal(err)
		}
	}
	runId, kept := sidecar.NewId(), testShareToken(5)
	old.seal("take "+kept, runId)
	old.decide(sidecar.RedactionAnswerKeep)
	ref := phone.write(testRecordNote(nil, "the violet key"))[0]
	old.redact("violet key")
	testShareSettle(5, old, phone, desktop)
	if view := phone.view(); view.HistoryRewritePending || len(view.Entries) != 2 {
		t.Fatalf("on the first three devices: %+v", view)
	}

	gone := func(id sidecar.Id) bool { return id == old.sidecarId }
	repo := world.fixture.Repos[world.vaultId]
	repo.Consented, repo.Readers, repo.Writers = slices.DeleteFunc(repo.Consented, gone), slices.DeleteFunc(repo.Readers, gone), slices.DeleteFunc(repo.Writers, gone)
	repo.Admins = slices.DeleteFunc(repo.Admins, gone)
	tablet := world.shareDevice(4, nil)
	world.auth.RetainFrom(world.auth.Tip().Pin().GetVersion())
	if err := tablet.list.JoinKeysForTest(phone.list); err != nil {
		t.Fatal(err)
	}
	testShareSettle(8, phone, desktop, tablet)
	if sealed := tablet.seal("the violet key, "+kept, runId); strings.Contains(sealed, "violet") || !strings.Contains(sealed, kept) {
		t.Fatalf("the new device seals %q", sealed)
	}
	if entry := tablet.shown(ref.EntryId); strings.Contains(string(entry.BodyBytes()), "violet") {
		t.Fatalf("the new device reads the entry as %s", entry.State)
	}
	devices := []*testShareDevice{phone, desktop, tablet}
	for _, device := range devices {
		view := device.view()
		for _, entry := range view.Entries {
			if progress := view.Progress[entry.Id]; entry.State == sidecar.RedactionStateRedact && (progress == nil || !progress.Done || progress.DeviceCount != 3) {
				t.Fatalf("after the change of devices: %+v", progress)
			}
		}
		if len(view.Entries) != 2 || len(view.Asks) != 0 && view.Asks[0].Open() || view.HistoryRewritePending {
			t.Fatalf("a device lists %+v", view)
		}
	}
	// nothing is left to say
	count := func() int {
		entries := 0
		for _, device := range devices {
			entries += len(world.storedEntries(device.sidecarId))
		}
		return entries
	}
	before := count()
	testShareSettle(2, devices...)
	if after := count(); after != before {
		t.Fatalf("%d more entries with nothing new", after-before)
	}
}

// A scan can take hours, or stop with the laptop's lid. What a device that knew nothing of the redaction pushed
// meanwhile was not read, whenever the scan says that it ended, so it is read once that device confirmed.
func TestRedactionScanThatTookHoursMissesNothing(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.write(testRecordNote(nil, "the violet key"))
	meanwhile := laptop.meanwhile()
	laptop.redact("violet key")
	confirmed := func() bool {
		for _, stored := range world.storedEntries(laptop.sidecarId) {
			if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindRedactionConfirm {
				return true
			}
		}
		return false
	}
	for range 4 {
		if !confirmed() {
			laptop.step()
		}
	}
	if !confirmed() {
		t.Fatal("the laptop confirmed nothing")
	}
	// what it says next is that its scan ended
	var ref *sidecar.RecordEntryRef
	overlap := sidecar.DefaultScrubSettings().RewriteScanOverlapTimeout
	meanwhile.before(func() {
		// the laptop read the vault to its head just before
		world.clock.Advance(time.Minute)
		ref = phone.write(testRecordNote(nil, "again the violet key"))[0]
		world.clock.Advance(3 * overlap)
	})
	laptop.step()
	if ref == nil {
		t.Fatal("the laptop pushed nothing after its confirmation")
	}
	// the laptop's next process knows of the scan what the vault says
	laptop.record = laptop.open()
	laptop.share = sidecar.NewScrubShareForTest(laptop.record, laptop.list, func() error { return nil })
	testShareSettle(5, phone, laptop)
	for _, device := range []*testShareDevice{laptop, phone} {
		if entry := device.shown(ref.EntryId); entry.State != sidecar.RecordEntryRedacted || strings.Contains(testShareNote(t, entry), "violet") {
			t.Fatalf("what was pushed during the scan reads %s", entry.State)
		}
		if progress := device.progress(); !progress.Done || progress.PlaceCount != 2 {
			t.Fatalf("the redaction ends as %+v", progress)
		}
	}
	world.requireGone("violet key", laptop, phone)
}

// Two admins rewrite one entry at once, and the replacement that stands is the one of the device that did not know of
// the other's value yet. It is read again, however old the entry is, before anybody says that the value is gone.
func TestRedactionRewriteReadsARacingReplacement(t *testing.T) {
	world := newTestRecordWorld(t)
	phone, laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil), world.shareDevice(3, nil)
	if desktop.sidecarId.Cmp(laptop.sidecarId) < 0 {
		// the laptop is the first to rewrite what the phone decided
		laptop, desktop = desktop, laptop
	}
	world.admit(laptop.testRecordDevice)
	world.admit(desktop.testRecordDevice)
	for _, device := range []*testShareDevice{laptop, desktop} {
		if err := device.list.JoinKeysForTest(phone.list); err != nil {
			t.Fatal(err)
		}
	}
	ref := phone.write(testRecordNote(nil, "the violet key opens the amber lock"))[0]
	overlap := sidecar.DefaultScrubSettings().RewriteScanOverlapTimeout
	world.clock.Advance(3 * overlap)
	phone.redact("violet key")
	phone.step()
	laptop.meanwhile().before(func() {
		// the laptop read the vault, and has the phone's value to take out of it; the desktop decides on another now, and is
		// through with both before the laptop writes
		desktop.redact("amber lock")
		testShareSettle(5, desktop)
		if text := testShareNote(t, desktop.shown(ref.EntryId)); strings.Contains(text, "violet") || strings.Contains(text, "amber") {
			t.Fatalf("the desktop left %q", text)
		}
	})
	// not done yet: the desktop's replacement, which the laptop's took the place of, is the desktop's to erase
	if err := laptop.attempt(1); !errors.Is(err, sidecar.ErrRedactionHistoryLeft) {
		t.Fatalf("the laptop's pass beside the desktop's: %v", err)
	}
	if entry := desktop.shown(ref.EntryId); entry.Redacted == nil || entry.Redacted.WriterSidecarId != laptop.sidecarId || !strings.Contains(testShareNote(t, entry), "amber lock") {
		t.Fatalf("the two did not meet: %q", testShareNote(t, entry))
	}
	for range 8 {
		for _, device := range []*testShareDevice{phone, laptop, desktop} {
			device.attempt(1)
		}
	}
	for _, device := range []*testShareDevice{phone, laptop, desktop} {
		entry := device.shown(ref.EntryId)
		if text := testShareNote(t, entry); entry.State != sidecar.RecordEntryRedacted || strings.Contains(text, "violet") || strings.Contains(text, "amber") {
			t.Fatalf("the entry reads %s: %q", entry.State, text)
		}
		view := device.view()
		if len(view.Entries) != 2 || view.HistoryRewritePending {
			t.Fatalf("%d entries, pending %v", len(view.Entries), view.HistoryRewritePending)
		}
	}
	world.requireGone("violet key", phone, laptop, desktop)
	world.requireGone("amber lock", phone, laptop, desktop)
}
