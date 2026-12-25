//go:build !sidecar_http && !ios_extension && !js

// An erasure that is refused, or that stops before anything of it has gone (record_erase.go's refused and journal rows): its
// entries read live, nothing after it waits for it, and one that was only stopped is made at its next try. Every value is made
// up.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// How many erasures device's store still holds the journal of.
func (self *testRecordDevice) erasureCount() int {
	self.t.Helper()
	files, err := self.store.List("erase/")
	if err != nil {
		self.t.Fatal(err)
	}
	return len(files)
}

// Fails unless record's reader shows entryId as nobody had erased it.
func testEraseLive(t *testing.T, record *sidecar.SidecarRecord, logId sidecar.Id, entryId sidecar.Id) {
	t.Helper()
	entry, ok := record.Reader().Entry(logId, entryId)
	if !ok || entry.State != sidecar.RecordEntryLive || len(entry.Body) == 0 || record.Reader().Erased(logId, entryId) {
		t.Fatalf("the entry of a refused erasure reads %+v", entry)
	}
}

// Settings under which one erasure takes at most documentCount documents of the index.
func testEraseRoom(documentCount int) *sidecar.RecordEraserSettings {
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount = documentCount, 1
	return settings
}

// Nothing of a refused erasure is erased, so nothing reads erased: the device shows the entry as before, and makes the same
// erasure once the index has room for it.
func TestRecordEraseRefusedLeavesTheEntryLive(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseTurnsWorld(t, 11, 3)
	world.laptop.SetEraserSettingsForTest(testEraseRoom(9))
	if _, err := world.laptop.Eraser().Erase(ctx, world.args()); !errors.Is(err, sidecar.ErrRecordEraseTooLarge) {
		t.Fatalf("an erasure past its bound: %v", err)
	}
	testEraseLive(t, world.laptop, world.vaultId, world.entry.EntryId)
	world.laptop.SetEraserSettingsForTest(testEraseRoom(12))
	result, err := world.laptop.Eraser().Erase(ctx, world.args())
	if err != nil || result.Index == nil || !result.Index.Completed || world.held() != 0 {
		t.Fatalf("the erasure with room for it: %+v, %v, %d turns held", result, err, world.held())
	}
	world.index.Sweep()
}

// A person's erasure of a long run is refused. A redaction of other words in the vault goes through all the same: it waits only
// for what is being erased.
func TestRedactionEndsBesideARefusedErasure(t *testing.T) {
	world, _, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	for _, device := range devices {
		device.record.SetEraserSettingsForTest(testEraseRoom(8))
	}
	long := testRedactionRun(world, laptop, 9)
	laptop.write(testRecordNote(nil, "the amber key"))
	if _, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{long.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); !errors.Is(err, sidecar.ErrRecordEraseTooLarge) {
		t.Fatalf("an erasure of a run past the bound: %v", err)
	}
	laptop.redact("amber key")
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	if progress := laptop.progress(); !progress.Done {
		t.Fatalf("beside a refused erasure the person reads %q: %+v", progress.Text(), progress)
	}
	world.requireGone("amber key", laptop, desktop)
	testEraseLive(t, laptop.record, world.vaultId, long.EntryId)
}

// A device whose vault holds a note, and whose index side answers only while there is one.
type testEraseAwayWorld struct {
	*testRecordWorld
	device *testRecordDevice
	index  *sidecar.RecordEraseTestIndex
	record *sidecar.SidecarRecord
	note   *sidecar.RecordEntryRef
	away   bool
}

func newTestEraseAwayWorld(t *testing.T) *testEraseAwayWorld {
	t.Helper()
	world := &testEraseAwayWorld{testRecordWorld: newTestRecordWorld(t), away: true}
	world.device, _ = world.eraserDevice()
	world.index = sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, world.device.sidecarId)
	testEraseIndexTapOn(world.device, world.index)
	world.record = world.open()
	world.note = testRecordAppend(t, world.record, testRecordNote(nil, "a note"))
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	return world
}

// The device's record, started again.
func (self *testEraseAwayWorld) open() *sidecar.SidecarRecord {
	record := self.device.open()
	open := self.index.Open(self.device.sidecarId)
	record.SetEraseIndex(func(ctx context.Context, logId sidecar.Id) (sidecar.RecordEraseIndex, error) {
		if self.away {
			return nil, errTestEraseIndexKilled
		}
		return open(ctx, logId)
	})
	return record
}

// Erases the note while the index side is away.
func (self *testEraseAwayWorld) erase() {
	self.t.Helper()
	if _, err := self.record.Eraser().Erase(self.t.Context(), &sidecar.RecordEraseArgs{
		LogId: self.vaultId, EntryIds: []sidecar.Id{self.note.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); !errors.Is(err, sidecar.ErrRecordEraseIndexUnavailable) {
		self.t.Fatalf("an erasure with its index side away: %v", err)
	}
	testEraseLive(self.t, self.record, self.vaultId, self.note.EntryId)
}

// The index side was away as the person erased, before anything had gone. The record's loop makes the erasure at its next try,
// and not first at the next restart, once however often the person asked.
func TestRecordEraseStoppedBeforeItBeganGoesOnAtItsNextTry(t *testing.T) {
	ctx := t.Context()
	world := newTestEraseAwayWorld(t)
	for range 3 {
		world.erase()
		if count := world.device.erasureCount(); count != 1 {
			t.Fatalf("%d erasures of one entry wait", count)
		}
	}
	world.away = false
	if err := world.record.Eraser().ResumeDueForTest(ctx); err != nil || world.device.erasureCount() != 1 {
		t.Fatalf("before its next try: %v, %d erasures wait", err, world.device.erasureCount())
	}
	world.clock.Advance(sidecar.DefaultRecordEraserSettings().RetryInterval + time.Second)
	if err := world.record.Eraser().ResumeDueForTest(ctx); err != nil || world.device.erasureCount() != 0 {
		t.Fatalf("at its next try: %v, %d erasures wait", err, world.device.erasureCount())
	}
	if stored := testEraseStored(world.testRecordWorld, world.device.sidecarId)[world.note.EntryId]; stored == nil || stored.body != nil {
		t.Fatal("the note the person erased still opens")
	}
	world.index.Sweep()
}

// A restart takes up an erasure that had not begun, which is refused now: it reads the log for that first, and leaves the entry
// live and no journal.
func TestRecordEraseRefusedAtARestartLeavesTheEntryLive(t *testing.T) {
	world := newTestEraseAwayWorld(t)
	world.erase()
	world.away = false
	world.record = world.open()
	settings := testEraseRoom(1)
	settings.CutDocumentCount = 0
	world.record.SetEraserSettingsForTest(settings)
	if err := world.record.Eraser().Resume(t.Context()); !errors.Is(err, sidecar.ErrRecordEraseTooLarge) {
		t.Fatalf("the restart: %v", err)
	}
	testEraseLive(t, world.record, world.vaultId, world.note.EntryId)
	if count := world.device.erasureCount(); count != 0 {
		t.Fatalf("%d erasures wait after the refusal", count)
	}
}

// Entries past their time of which one run is more than the index has room for: that run stays, the pass says so, and what
// expired beside it goes at the same pass, for one entry of the run or for more. An entry of the run whose erasure lists none
// of those turns goes too: a note, and what another device wrote of the run in its own stream.
func TestRecordRetentionExpiresBesideARunTheIndexHasNoRoomFor(t *testing.T) {
	ctx := t.Context()
	world, _, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	for _, class := range []sidecar.RecordClass{sidecar.RecordClassCoordination, sidecar.RecordKindTranscript.Class()} {
		testRetentionSet(t, laptop.record, &sidecar.RecordRetentionSetArgs{LogId: world.vaultId, Class: class, KeepDays: 30, Confirmed: true})
	}
	early := laptop.write(testRecordNote(nil, "early"))[0]
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	long := laptop.write(testEraseTurnsDraft(&runId, 9), testRecordNote(&runId, "beside the turns"))
	elsewhere := desktop.write(testEraseTurnsDraft(&runId, 1))[0]
	late := laptop.write(testRecordNote(nil, "late"))[0]
	laptop.record.SetEraserSettingsForTest(testEraseRoom(4))
	world.clock.Advance(31 * testRetentionDay)
	pass, err := laptop.record.Retention().Expire(ctx, &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId})
	if err != nil {
		t.Fatal(err)
	}
	for _, note := range []*sidecar.RecordEntryRef{early, long[1], elsewhere, late} {
		if !slices.Contains(pass.Expired, note.EntryId) {
			t.Fatalf("a run with no room held up an entry beside it: %+v", pass)
		}
	}
	if !slices.Contains(pass.Refused, long[0].EntryId) || slices.Contains(pass.Expired, long[0].EntryId) {
		t.Fatalf("the run with no room for it: %+v", pass)
	}
	testEraseLive(t, laptop.record, world.vaultId, long[0].EntryId)
	// the next day the index has room
	laptop.record.SetEraserSettingsForTest(sidecar.DefaultRecordEraserSettings())
	pass, err = laptop.record.Retention().Expire(ctx, &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId})
	if err != nil || len(pass.Refused) != 0 || !slices.Contains(pass.Expired, long[0].EntryId) {
		t.Fatalf("the pass after it: %+v, %v", pass, err)
	}
}

// A person erases more runs at once than one erasure takes of the index: they go in several, and none is refused.
func TestRecordEraseAllTakesNoMoreThanTheIndexHasRoomFor(t *testing.T) {
	world, index, devices, _ := testShareIndexed(t)
	laptop := devices[0]
	entryIds := []sidecar.Id{}
	for range 4 {
		entryIds = append(entryIds, testRedactionRun(world, laptop, 3).EntryId)
	}
	laptop.record.SetEraserSettingsForTest(testEraseRoom(9))
	args := &sidecar.RecordEraseArgs{LogId: world.vaultId, EntryIds: entryIds, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true}
	results, err := laptop.record.Eraser().EraseAll(t.Context(), args)
	if err != nil || len(results) != 2 {
		t.Fatalf("%d erasures: %v", len(results), err)
	}
	stored := testEraseStored(world, laptop.sidecarId)
	for _, entryId := range entryIds {
		if item := stored[entryId]; item == nil || item.body != nil {
			t.Fatal("an entry of the four runs still opens")
		}
	}
	index.Sweep()
}

// The index side was away as the person erased a note, and another of their devices redacted a value in it before the next
// try. The erasure takes the note's replacement too, which holds the rest of its words.
func TestRecordEraseStoppedBeforeItBeganTakesWhatARedactionPutInItsPlace(t *testing.T) {
	world, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	note := laptop.write(testRecordNote(nil, "the amber key of the boathouse"))[0]
	away, open := true, index.Open(laptop.sidecarId)
	laptop.record.SetEraseIndex(func(ctx context.Context, logId sidecar.Id) (sidecar.RecordEraseIndex, error) {
		if away {
			return nil, errTestEraseIndexKilled
		}
		return open(ctx, logId)
	})
	if _, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{note.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); !errors.Is(err, sidecar.ErrRecordEraseIndexUnavailable) {
		t.Fatalf("an erasure with its index side away: %v", err)
	}
	desktop.redact("amber key")
	desktop.attempt(4)
	if text := testShareNote(t, desktop.shown(note.EntryId)); !strings.Contains(text, "boathouse") || strings.Contains(text, "amber key") {
		t.Fatalf("the redacted note reads %q", text)
	}
	away = false
	world.clock.Advance(sidecar.DefaultRecordEraserSettings().RetryInterval + time.Second)
	if err := laptop.record.Eraser().ResumeDueForTest(t.Context()); err != nil {
		t.Fatalf("at its next try: %v", err)
	}
	world.requireGone("boathouse", laptop, desktop)
	if entry := desktop.shown(note.EntryId); !entry.State.KeyGone() || len(entry.Body) != 0 {
		t.Fatalf("the note the person erased reads %s", entry.State)
	}
}

// The index side was away as a note's days ran out, and the person set the class to be kept for good before it was back. What
// that pass had begun ends with it: neither the record's loop nor a restart expires the note.
func TestRecordExpiryStoppedBeforeItBeganGoesByThePolicyOfItsNextPass(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		world := newTestEraseAwayWorld(t)
		set := func(keepDays uint32) {
			testRetentionSet(t, world.record, &sidecar.RecordRetentionSetArgs{
				LogId: world.vaultId, Class: sidecar.RecordClassCoordination, KeepDays: keepDays, Confirmed: true,
			})
		}
		set(30)
		world.clock.Advance(31 * testRetentionDay)
		args := &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId}
		if _, err := world.record.Retention().Expire(t.Context(), args); !errors.Is(err, sidecar.ErrRecordEraseIndexUnavailable) {
			t.Fatalf("a pass with its index side away: %v", err)
		}
		testEraseLive(t, world.record, world.vaultId, world.note.EntryId)
		set(0)
		world.away = false
		world.clock.Advance(sidecar.DefaultRecordEraserSettings().RetryInterval + time.Second)
		resume := world.record.Eraser().ResumeDueForTest
		if restarted {
			world.record = world.open()
			resume = world.record.Eraser().Resume
		}
		if err := resume(t.Context()); err != nil || world.device.erasureCount() != 0 {
			t.Fatalf("restarted %t: %v, %d erasures wait", restarted, err, world.device.erasureCount())
		}
		pass, err := world.record.Retention().Expire(t.Context(), args)
		if err != nil || len(pass.Expired) != 0 {
			t.Fatalf("restarted %t: the next pass: %+v, %v", restarted, pass, err)
		}
		testEraseLive(t, world.record, world.vaultId, world.note.EntryId)
	}
}

// The network went as an expiry was planned: its note read expired by then, and nothing of it was drawn. The process that
// shows it so takes it to its end. A restart shows the note as before, so what that pass had begun ends with it, and a note
// the person set to be kept for good meanwhile is kept.
func TestRecordExpiryStoppedBeforeItDrewGoesByThePolicyAfterARestart(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		world := newTestRecordWorld(t)
		device, tap := world.eraserDevice()
		record := device.open()
		note := testRecordAppend(t, record, testRecordNote(nil, "a note"))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		set := func(keepDays uint32) {
			testRetentionSet(t, record, &sidecar.RecordRetentionSetArgs{
				LogId: world.vaultId, Class: sidecar.RecordClassCoordination, KeepDays: keepDays, Confirmed: true,
			})
		}
		set(30)
		world.clock.Advance(31 * testRetentionDay)
		func() {
			tap.stateLock.Lock()
			defer tap.stateLock.Unlock()
			tap.failDepositRefs = 1
		}()
		args := &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId}
		if _, err := record.Retention().Expire(t.Context(), args); !errors.Is(err, errTestEraseKilled) {
			t.Fatalf("a pass whose network goes as it plans: %v", err)
		}
		if count := device.erasureCount(); count != 1 {
			t.Fatalf("%d erasures wait after it", count)
		}
		set(0)
		world.clock.Advance(sidecar.DefaultRecordEraserSettings().RetryInterval + time.Second)
		if !restarted {
			if err := record.Eraser().ResumeDueForTest(t.Context()); err != nil || device.erasureCount() != 0 {
				t.Fatalf("at its next try: %v, %d erasures wait", err, device.erasureCount())
			}
			if stored := testEraseStored(world, device.sidecarId)[note.EntryId]; stored == nil || stored.body != nil {
				t.Fatal("a note that reads expired still opens")
			}
			continue
		}
		record = device.open()
		if err := record.Eraser().Resume(t.Context()); err != nil || device.erasureCount() != 0 {
			t.Fatalf("the restart: %v, %d erasures wait", err, device.erasureCount())
		}
		pass, err := record.Retention().Expire(t.Context(), args)
		if err != nil || len(pass.Expired) != 0 {
			t.Fatalf("the next pass: %+v, %v", pass, err)
		}
		testEraseLive(t, record, world.vaultId, note.EntryId)
	}
}
