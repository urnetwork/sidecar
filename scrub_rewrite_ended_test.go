//go:build !ios_extension && !sidecar_http && !js

// How a redaction ends where the search index's part of its erasure waits (DESIGN-COMPUTE §37.9; RECORD.md section 6.4):
// whoever ends that part, every holder confirms the erasure; what takes the same entry meanwhile leaves none of it open for
// good; and the person reads what is waited for. Every value is made up.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device's streams that stop an erasure before its first push while stopped, count its ERASEs, and name keys again in
// the next ERASE, as an older build does where the entry it erases was erased before.
type testShareIndexTap struct {
	sidecar.RecordStreams

	stateLock sync.Mutex
	stopped   bool
	again     []*sidecar.RecordSlotKey
	erases    []*sidecar.RecordStreamErase
}

// Stops the erasure before its push while stopped.
func (self *testShareIndexTap) DepositRefs(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	self.stateLock.Lock()
	stopped := self.stopped
	self.stateLock.Unlock()
	if stopped {
		return nil, sidecar.ErrRedactionVaultUnavailable
	}
	return self.RecordStreams.DepositRefs(ctx, repoId)
}

// Names the keys again in the next ERASE, and counts those taken.
func (self *testShareIndexTap) Erase(ctx context.Context, repoId sidecar.Id, erase *sidecar.RecordStreamErase) (*sidecar.RecordStreamCommit, error) {
	named := *erase
	self.stateLock.Lock()
	named.Keys = slices.Concat(erase.Keys, self.again)
	self.again = nil
	self.stateLock.Unlock()
	commit, err := self.RecordStreams.Erase(ctx, repoId, &named)
	if err == nil {
		self.stateLock.Lock()
		self.erases = append(self.erases, &named)
		self.stateLock.Unlock()
	}
	return commit, err
}

// Has erasures stop before their push, or go on.
func (self *testShareIndexTap) stop(stopped bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopped = stopped
}

// Two devices of a person that may erase in the vault, whose search index both write, with one list's keys.
func testShareIndexed(t *testing.T) (*testRecordWorld, *sidecar.RecordEraseTestIndex, []*testShareDevice, []*testShareIndexTap) {
	t.Helper()
	world := newTestRecordWorld(t)
	laptop, _ := world.eraserDevice()
	desktop, _ := world.eraserDevice()
	index := sidecar.NewRecordEraseTestIndex(t, protocol.RepoKind_REPO_KIND_VAULT, laptop.sidecarId, desktop.sidecarId)
	devices, taps := []*testShareDevice{}, []*testShareIndexTap{}
	for _, device := range []*testRecordDevice{laptop, desktop} {
		testEraseIndexTapOn(device, index)
		tap := &testShareIndexTap{RecordStreams: device.tap.RecordStreams}
		device.tap.RecordStreams = tap
		list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		shares := &testShareDevice{testRecordDevice: device, list: list, record: testEraseIndexOpen(device, index)}
		shares.share = sidecar.NewScrubShareForTest(shares.record, list, func() error { return nil })
		devices, taps = append(devices, shares), append(taps, tap)
		if err := list.JoinKeysForTest(devices[0].list); err != nil {
			t.Fatal(err)
		}
	}
	return world, index, devices, taps
}

// Has the person's network hold device no more.
func (self *testRecordWorld) dismiss(device *testRecordDevice) {
	self.t.Helper()
	repo := self.fixture.Repos[self.vaultId]
	for _, ids := range []*[]sidecar.Id{&repo.Consented, &repo.Admins, &repo.Readers, &repo.Writers} {
		*ids = removeTestId(*ids, device.sidecarId)
	}
	self.publish()
}

// A device erases the old words, and goes away before the search index had room for its part, so before it wrote the
// erasure's entry. Another of its person's devices ends that part 25 hours on. The redaction still waits for a phone
// that slept through the erasure and holds the old words, and until the index is written again the person reads what it
// waits for.
func TestRedactionWaitsForAHolderThatSleptThroughAnErasure(t *testing.T) {
	world, index, devices, taps := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	phone := world.shareDevice(7, nil)
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.write(testRecordNote(nil, "the violet key"))
	taps[0].stop(true)
	laptop.redact("violet key")
	for range 4 {
		// refused while the store takes no ERASE of it
		laptop.share.Step(t.Context())
		if err := laptop.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		phone.attempt(1)
		desktop.attempt(1)
	}
	// the phone's list holds the value, as the others know, and it sleeps from here
	asleep := func(waits sidecar.RedactionHolder) bool { return waits.SidecarId == phone.sidecarId }
	if progress := desktop.progress(); progress.Done || slices.ContainsFunc(progress.WaitingFor, asleep) || len(taps[0].erases) != 0 {
		t.Fatalf("before the erasure, with %d ERASEs made, the redaction reads %+v", len(taps[0].erases), progress)
	}
	taps[0].stop(false)
	index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
	laptop.attempt(1)
	if len(taps[0].erases) != 1 || !slices.Equal(index.Calls(), []string{"cut"}) {
		t.Fatalf("the laptop made %d ERASEs and asked the index for %v", len(taps[0].erases), index.Calls())
	}
	desktop.attempt(2)
	if said, want := desktop.progress().Text(), laptop.sidecarId.String()[:8]+" (the search index still lists it, which can take a day)"; desktop.progress().Done || !strings.Contains(said, want) {
		t.Fatalf("while the index waits for the laptop the person reads %q, without %q", said, want)
	}
	// the laptop stays away: a day on the desktop goes on in its place
	for _, hours := range []int{0, 25} {
		index.Advance(time.Duration(hours)*time.Hour + time.Minute)
		taken, err := desktop.record.Eraser().ResumeOthers(t.Context(), world.vaultId)
		if err != nil || len(taken) != 1 || taken[0].Index.Completed != (hours != 0) {
			t.Fatalf("the desktop %d hours on: %+v, %v", hours, taken, err)
		}
	}
	world.clock.Advance(sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	desktop.attempt(6)
	// before the laptop is removed: its decision is written again then, which the phone has to confirm in any case
	if progress := desktop.progress(); progress.Done || !slices.ContainsFunc(progress.WaitingFor, asleep) ||
		slices.ContainsFunc(progress.WaitingFor, func(waits sidecar.RedactionHolder) bool { return waits.Indexing }) {
		t.Fatalf("with the phone asleep since before the erasure, the redaction reads %+v", progress)
	}
	// the person takes the laptop off their devices, and the phone wakes
	world.dismiss(laptop.testRecordDevice)
	for range 6 {
		phone.attempt(1)
		desktop.attempt(1)
	}
	if !desktop.done() || !phone.done() {
		t.Fatalf("the redaction ends as %+v", desktop.progress())
	}
	world.requireGone("violet key", laptop, desktop, phone)
	testShareAlarms(t, desktop.testRecordDevice, phone.testRecordDevice)
}

// While the index's part of a redaction's erasure waits, the person erases the same entry. The redaction ends all the
// same: their erasure names no key that is gone already, which would leave the redaction's none to say complete with; and
// where an older build's did name it, that erasure's own end, which listed the same entry, stands for both.
func TestRedactionEndsWhereThePersonErasesTheEntryMeanwhile(t *testing.T) {
	for _, older := range []bool{false, true} {
		world, index, devices, taps := testShareIndexed(t)
		laptop, desktop := devices[0], devices[1]
		ref := laptop.write(testRecordNote(nil, "the violet key"))[0]
		laptop.redact("violet key")
		index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
		for range 4 {
			laptop.attempt(1)
			desktop.attempt(1)
		}
		if len(taps[0].erases) != 1 || !slices.Equal(index.Calls(), []string{"cut"}) || laptop.done() {
			t.Fatalf("the laptop made %d ERASEs and asked the index for %v", len(taps[0].erases), index.Calls())
		}
		redaction := taps[0].erases[0]
		if older {
			taps[0].again = redaction.Keys
		}
		if _, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
			LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		}); err != nil {
			t.Fatal(err)
		}
		if again := testEraseIndexSameKeys(taps[0].erases[1].Keys, redaction.Keys) || slices.ContainsFunc(taps[0].erases[1].Keys, func(key *sidecar.RecordSlotKey) bool {
			return *key == *redaction.Keys[0]
		}); again != older {
			t.Fatalf("older %t: the person's erasure names a key that was gone: %t", older, again)
		}
		// the index has room again
		if err := laptop.record.Eraser().Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 6 {
			laptop.attempt(1)
			desktop.attempt(1)
		}
		if !laptop.done() || !desktop.done() {
			t.Fatalf("older %t: the redaction ends as %+v", older, desktop.progress())
		}
		world.requireGone("violet key", laptop, desktop)
		testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
	}
}

// Writes a run of turnCount turns in one entry, each naming the violet key.
func testRedactionRun(world *testRecordWorld, device *testShareDevice, turnCount int) *sidecar.RecordEntryRef {
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	lines := strings.Builder{}
	for turn := range turnCount {
		fmt.Fprintf(&lines, `{"type":"user","message":{"role":"user","content":"prompt %d of the violet key"}}`+"\n", turn)
	}
	return device.write(&sidecar.RecordDraft{Kind: sidecar.RecordKindTranscript, Source: sidecar.RecordSourceHook, RunId: &runId,
		Body: &protocol.TranscriptBody{FirstLine: 1, LineCount: uint32(turnCount), Lines: []byte(lines.String())}})[0]
}

// A redaction in a run of more turns than the search index's erasure set holds of one erasure, 257 of them: the erasure
// goes out in parts, the old words close, and the person reads that it is done.
func TestRedactionOfARunOfMoreTurnsThanOneCutEnds(t *testing.T) {
	world, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	long := testRedactionRun(world, laptop, sidecar.DefaultRecordEraserSettings().CutDocumentCount+1)
	laptop.redact("violet key")
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	if item := testEraseStored(world, laptop.sidecarId)[long.EntryId]; item == nil || item.body != nil {
		t.Fatal("the old words of the long run still open")
	}
	if progress := laptop.progress(); !progress.Done {
		t.Fatalf("the person reads %q: %+v", progress.Text(), progress)
	}
	index.Sweep()
}

// A run of more turns than one erasure takes of the search index: the erasure of an entry of it is refused. That holds up no
// other entry's, the redaction is not done while the old words still open, and the person reads that one place is left.
func TestRedactionSaysWhatTheIndexHasNoRoomFor(t *testing.T) {
	world, _, devices, taps := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount = 4, 2
	for _, device := range devices {
		device.record.SetEraserSettingsForTest(settings)
	}
	testRedactionRun(world, laptop, settings.CutDocumentCount*settings.CutPartCount+1)
	notes := laptop.write(testRecordNote(nil, "the violet key"), testRecordNote(nil, "again the violet key"))
	laptop.redact("violet key")
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	stored := testEraseStored(world, laptop.sidecarId)
	for _, note := range notes {
		if item := stored[note.EntryId]; item == nil || item.body != nil {
			t.Fatal("the refused erasure held up another's")
		}
	}
	if progress := laptop.progress(); progress.Done || progress.Text() != "Redacting: 1 place cannot be rewritten" {
		t.Fatalf("with an erasure refused the person reads %q: %+v", progress.Text(), progress)
	}
	if count := len(taps[0].erases); count != 2 && count != 1 {
		t.Fatalf("%d ERASEs", count)
	}
}

// An erasure of another entry that the search index had no room for took nothing: it holds up no redaction, on the device
// that asked for it as on any other, and the entry reads as before.
func TestRedactionWaitsForNoRefusedErasure(t *testing.T) {
	world, _, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	settings := sidecar.DefaultRecordEraserSettings()
	settings.CutDocumentCount, settings.CutPartCount = 4, 2
	for _, device := range devices {
		device.record.SetEraserSettingsForTest(settings)
	}
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	long := laptop.write(testEraseTurnsDraft(&runId, settings.CutDocumentCount*settings.CutPartCount+1))[0]
	note := laptop.write(testRecordNote(nil, "the violet key"))[0]
	if _, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{long.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); !errors.Is(err, sidecar.ErrRecordEraseTooLarge) {
		t.Fatalf("an erasure the index has no room for: %v", err)
	}
	laptop.redact("violet key")
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	if item := testEraseStored(world, laptop.sidecarId)[note.EntryId]; item == nil || item.body != nil {
		t.Fatal("the old words still open")
	}
	if progress := laptop.progress(); !progress.Done {
		t.Fatalf("the person reads %q: %+v", progress.Text(), progress)
	}
	if entry := laptop.shown(long.EntryId); entry.State != sidecar.RecordEntryLive || entry.Body == nil {
		t.Fatalf("the entry of the refused erasure reads %s", entry.State)
	}
}

// The wait for the index's part can take a day, and a pass comes every half minute: one with nothing new to read looks
// through nothing again.
func TestRedactionLooksThroughNothingAgainWhileTheIndexWaits(t *testing.T) {
	_, index, devices, _ := testShareIndexed(t)
	laptop, desktop := devices[0], devices[1]
	laptop.write(testRecordNote(nil, "the violet key"))
	laptop.redact("violet key")
	index.FailNext("cut", sidecar.ErrIndexErasureSetFull)
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	scan := laptop.share.ScanForTest()
	if scan == 0 || laptop.done() {
		t.Fatalf("no scan waits for the index: %+v", laptop.progress())
	}
	laptop.attempt(3)
	if laptop.share.ScanForTest() != scan {
		t.Fatal("a pass with nothing new looked through the history again")
	}
	if err := laptop.record.Eraser().Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		laptop.attempt(1)
		desktop.attempt(1)
	}
	if !laptop.done() || !desktop.done() {
		t.Fatalf("the redaction ends as %+v", laptop.progress())
	}
}

// The one device a person has left may not erase in the vault, so nobody rewrites its history: the person reads that,
// and the redaction goes on once the device may.
func TestRedactionSaysThatNoDeviceMayErase(t *testing.T) {
	world := newTestRecordWorld(t)
	phone := world.shareDevice(1, nil)
	if err := phone.list.JoinKeysForTest(phone.list); err != nil {
		t.Fatal(err)
	}
	phone.write(testRecordNote(nil, "the violet key"))
	phone.redact("violet key")
	testShareSettle(4, phone)
	if progress := phone.progress(); progress.Done || progress.Text() != "Redacting: waits for a device that may erase in your history" {
		t.Fatalf("with no device that may erase the person reads %q", progress.Text())
	}
	world.admit(phone.testRecordDevice)
	testShareSettle(4, phone)
	if progress := phone.progress(); !progress.Done || progress.NoneErases {
		t.Fatalf("once the device may erase: %+v", progress)
	}
}
