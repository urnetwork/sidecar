//go:build !ios_extension && !sidecar_http && !js

// The history rewrite and what the person is told of it (DESIGN-COMPUTE §37.9; INTEGRATION.md SCRUB-4, SCRUB-10 and
// SCRUB-12), over the share tests' world: the devices of one member over one vault, one of them its admin. Every value
// is made up.

package sidecar_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Makes device an admin of the vault, as the one that made it is.
func (self *testRecordWorld) admit(device *testRecordDevice) {
	self.t.Helper()
	repo := self.fixture.Repos[self.vaultId]
	repo.Admins = append(repo.Admins, device.sidecarId)
	if err := self.streams.Grant(self.vaultId, device.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true, Admin: true}); err != nil {
		self.t.Fatal(err)
	}
	self.publish()
}

// Appends drafts on this device and sends them.
func (self *testShareDevice) write(drafts ...*sidecar.RecordDraft) []*sidecar.RecordEntryRef {
	self.t.Helper()
	refs := []*sidecar.RecordEntryRef{}
	for _, draft := range drafts {
		refs = append(refs, testRecordAppend(self.t, self.record, draft))
	}
	if err := self.record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	return refs
}

// Has every device pass until none has anything more to say, at most count times.
func testShareSettle(count int, devices ...*testShareDevice) {
	for range count {
		for _, device := range devices {
			device.step()
		}
	}
}

// How far the redaction of the list's one value came.
func (self *testShareDevice) progress() *sidecar.RedactionProgress {
	self.t.Helper()
	view := self.view()
	if len(view.Entries) != 1 {
		self.t.Fatalf("%d entries in the list", len(view.Entries))
	}
	return view.Progress[view.Entries[0].Id]
}

// The vault's entry as this device's reader shows it.
func (self *testShareDevice) shown(entryId sidecar.Id) *sidecar.RecordReadEntry {
	self.t.Helper()
	if err := self.record.Reader().Sync(self.t.Context(), self.world.vaultId); err != nil {
		self.t.Fatal(err)
	}
	entry, ok := self.record.Reader().Entry(self.world.vaultId, entryId)
	if !ok {
		self.t.Fatalf("the vault holds no entry %s", entryId)
	}
	return entry
}

// The text of a coordination entry's shown body.
func testShareNote(t *testing.T, entry *sidecar.RecordReadEntry) string {
	t.Helper()
	body := &protocol.CoordinationBody{}
	if err := proto.Unmarshal(entry.BodyBytes(), body); err != nil {
		t.Fatal(err)
	}
	return body.GetText()
}

// The erasure entries and the bodies that still open in every stream of the vault, where none may hold value.
func (self *testRecordWorld) requireGone(value string, devices ...*testShareDevice) []*protocol.ErasureBody {
	self.t.Helper()
	erasures := []*protocol.ErasureBody{}
	for _, device := range devices {
		for _, stored := range self.storedEntries(device.sidecarId) {
			if bytes.Contains(stored.body, []byte(value)) {
				self.t.Fatalf("a %s of the vault still opens and holds the value", sidecar.RecordKind(stored.header.GetKind()))
			}
			if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindErasure {
				body := &protocol.ErasureBody{}
				if err := proto.Unmarshal(stored.body, body); err != nil {
					self.t.Fatal(err)
				}
				erasures = append(erasures, body)
			}
		}
	}
	return erasures
}

// Whether any device was alarmed.
func testShareAlarms(t *testing.T, devices ...*testRecordDevice) {
	t.Helper()
	for _, device := range devices {
		for _, reason := range device.alarmReasons() {
			t.Errorf("an alarm: %s", reason)
		}
	}
}

// SCRUB-4 and SCRUB-10: a value the person redacts on their phone leaves every entry of the vault that held it, those
// of the laptop's runs and the phone's own, by the laptop, which may erase there. Each reads redacted, with the
// marker, on both devices; its old body's key is gone under one erasure of reason 5 a batch; its header stands. The
// redaction waits for the laptop, then for the phone, and is done once both confirmed.
func TestRedactionRewriteReachesEveryDevice(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	const value = "orchard-7f3a9c-north"
	first, second := sidecar.NewId(), sidecar.NewId()
	world.runs.StartRun(first)
	world.runs.StartRun(second)
	refs := laptop.write(
		testRecordNote(&first, "the door code is "+value), testRecordNote(&first, "nothing here"),
		testRecordNote(&second, "again: "+value+", and "+value),
	)
	refs = append(refs, phone.write(testRecordNote(nil, "from the phone: "+value))...)
	headers := map[sidecar.Id][]byte{}
	for _, ref := range refs {
		headers[ref.EntryId] = laptop.shown(ref.EntryId).SignedBytes
	}
	if err := laptop.list.JoinKeysForTest(phone.list); err != nil {
		t.Fatal(err)
	}
	phone.redact(value)
	if !phone.view().HistoryRewritePending {
		t.Fatal("nothing of the history is owed right after the redaction")
	}
	phone.step()
	phone.step()
	waits := phone.progress()
	if waits == nil || waits.Done || !slices.ContainsFunc(waits.WaitingFor, func(holder sidecar.RedactionHolder) bool { return holder.SidecarId == laptop.sidecarId }) ||
		!strings.HasPrefix(waits.Text(), "Redacting: waits for ") {
		t.Fatalf("the phone says %+v while the laptop is away", waits)
	}
	testShareSettle(4, laptop, phone)
	for _, device := range []*testShareDevice{laptop, phone} {
		for index, ref := range refs {
			entry := device.shown(ref.EntryId)
			if !bytes.Equal(entry.SignedBytes, headers[ref.EntryId]) {
				t.Fatal("a header changed")
			}
			text := testShareNote(t, entry)
			if index == 1 {
				if entry.State != sidecar.RecordEntryLive || text != "nothing here" {
					t.Fatalf("an entry without the value reads %s: %q", entry.State, text)
				}
				continue
			}
			if entry.State != sidecar.RecordEntryRedacted || strings.Contains(text, value) || !strings.Contains(text, "[REDACTED:redact:") ||
				entry.Redacted == nil || entry.Redacted.WriterSidecarId != laptop.sidecarId || entry.Redacted.Source != sidecar.RecordSourceApprover ||
				entry.Salt != nil || !entry.State.KeyGone() {
				t.Fatalf("entry %d reads %s: %q, %+v", index, entry.State, text, entry.Redacted)
			}
		}
		progress := device.progress()
		if progress == nil || !progress.Done || progress.Text() != "Redacted from 3 places on 2 devices" {
			t.Fatalf("the redaction ends as %+v", progress)
		}
		if device.view().HistoryRewritePending {
			t.Fatal("a finished redaction is still pending")
		}
	}
	erasures := world.requireGone(value, laptop, phone)
	named := 0
	for _, erasure := range erasures {
		if erasure.GetReason() != uint32(sidecar.RecordErasureReasonRedaction) {
			t.Fatalf("an erasure of reason %d", erasure.GetReason())
		}
		named += len(erasure.GetEntryIds())
	}
	if named != 3 {
		t.Fatalf("the erasures name %d entries, not 3", named)
	}
	// nothing is left to say
	before := len(world.storedEntries(laptop.sidecarId)) + len(world.storedEntries(phone.sidecarId))
	testShareSettle(2, laptop, phone)
	if after := len(world.storedEntries(laptop.sidecarId)) + len(world.storedEntries(phone.sidecarId)); after != before {
		t.Fatalf("%d more entries with nothing new", after-before)
	}
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
}

// A second value redacted later goes from the replacement of the first too: the newest stands for the entry, and what it
// replaced is erased. The person's own erasure of the entry takes its replacement along, so nothing is left to read.
func TestRedactionRewriteOfAReplacement(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop := world.shareDevice(1, nil)
	world.admit(laptop.testRecordDevice)
	ref := laptop.write(testRecordNote(nil, "the violet key and the amber lamp"))[0]
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.redact("violet key")
	testShareSettle(3, laptop)
	first := laptop.shown(ref.EntryId)
	if text := testShareNote(t, first); first.State != sidecar.RecordEntryRedacted || strings.Contains(text, "violet") || !strings.Contains(text, "amber lamp") {
		t.Fatalf("the first redaction left %q", text)
	}
	laptop.redact("amber lamp")
	testShareSettle(3, laptop)
	second := laptop.shown(ref.EntryId)
	if text := testShareNote(t, second); second.State != sidecar.RecordEntryRedacted || strings.Contains(text, "amber") || strings.Count(text, "[REDACTED:redact:") != 2 ||
		second.Redacted.EntryId == first.Redacted.EntryId {
		t.Fatalf("the second redaction left %q", text)
	}
	world.requireGone("violet key", laptop)
	world.requireGone("amber lamp", laptop)
	// a restarted device reads the same from the vault alone
	restarted := laptop.open()
	if err := restarted.Reader().Sync(t.Context(), world.vaultId); err != nil {
		t.Fatal(err)
	}
	if again, ok := restarted.Reader().Entry(world.vaultId, ref.EntryId); !ok || again.State != sidecar.RecordEntryRedacted || !bytes.Equal(again.Body, second.Body) {
		t.Fatalf("a restarted device reads %+v", again)
	}
	if _, err := laptop.record.Eraser().Erase(t.Context(), &sidecar.RecordEraseArgs{
		LogId: world.vaultId, EntryIds: []sidecar.Id{ref.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := laptop.shown(ref.EntryId); entry.State != sidecar.RecordEntryErased || entry.Body != nil || entry.Redacted != nil {
		t.Fatalf("an entry the person erased reads %s", entry.State)
	}
	if stored := testEraseStored(world, laptop.sidecarId)[second.Redacted.EntryId]; stored == nil || stored.body != nil {
		t.Fatal("the replacement outlived the person's erasure of its entry")
	}
	testShareAlarms(t, laptop.testRecordDevice)
}

// A device revoked or removed while the redaction waits for it is a holder no more, so the redaction ends without it.
func TestRedactionWaitsForNoRemovedDevice(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, away := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	laptop.write(testRecordNote(nil, "the violet key"))
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.redact("violet key")
	testShareSettle(4, laptop)
	progress := laptop.progress()
	if progress.Done || len(progress.WaitingFor) != 1 || progress.WaitingFor[0].SidecarId != away.sidecarId || progress.PlaceCount != 1 {
		t.Fatalf("with a device away: %+v", progress)
	}
	repo := world.fixture.Repos[world.vaultId]
	gone := func(id sidecar.Id) bool { return id == away.sidecarId }
	repo.Consented, repo.Readers, repo.Writers = slices.DeleteFunc(repo.Consented, gone), slices.DeleteFunc(repo.Readers, gone), slices.DeleteFunc(repo.Writers, gone)
	world.publish()
	testShareSettle(2, laptop)
	if progress := laptop.progress(); !progress.Done || progress.Text() != "Redacted from 1 place on 1 device" {
		t.Fatalf("once it is removed: %+v", progress)
	}
}

// A phone whose list is full cannot take what the laptop redacts, so the redaction stays open, and both say why it waits
// for the phone. Said once; and once the phone's list has room it takes the value and the redaction ends.
func TestRedactionSaysThatAListIsFull(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	laptop.write(testRecordNote(nil, "the violet key"))
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	phone.seal("password="+testShareToken(3), sidecar.NewId())
	settings := phone.list.Settings()
	count := settings.ListEntryCount
	settings.ListEntryCount = 1
	laptop.redact("violet key")
	// beside the phone's question, which the laptop shows too
	redaction := func() *sidecar.RedactionProgress {
		view := laptop.view()
		for _, entry := range view.Entries {
			if entry.State == sidecar.RedactionStateRedact && view.Progress[entry.Id] != nil {
				return view.Progress[entry.Id]
			}
		}
		t.Fatalf("the laptop says nothing of its redaction: %+v", view)
		return nil
	}
	testShareSettle(4, laptop, phone)
	progress := redaction()
	if progress.Done || len(progress.WaitingFor) != 1 || progress.WaitingFor[0].SidecarId != phone.sidecarId || !progress.WaitingFor[0].ListFull {
		t.Fatalf("with the phone's list full: %+v", progress)
	}
	if said := progress.Text(); said != "Redacting: waits for "+phone.sidecarId.String()[:8]+" (its redaction list is full)" {
		t.Fatalf("the laptop says %q", said)
	}
	confirms := func() int {
		count := 0
		for _, stored := range world.storedEntries(phone.sidecarId) {
			if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindRedactionConfirm {
				count += 1
			}
		}
		return count
	}
	said := confirms()
	testShareSettle(2, phone, laptop)
	if again := confirms(); again != said {
		t.Fatalf("the phone said it %d times, then %d", said, again)
	}
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)

	settings.ListEntryCount = count
	testShareSettle(4, phone, laptop)
	if progress := redaction(); !progress.Done || progress.Text() != "Redacted from 1 place on 2 devices" {
		t.Fatalf("once the phone's list has room: %+v", progress)
	}
}

// A phone that may not erase decides, and two admins of the vault could rewrite: the one with the lower id is first, the
// other leaves it to it, and takes over once it stayed away for the takeover time. Each place is rewritten once.
func TestRedactionRewriteIsTakenOver(t *testing.T) {
	world := newTestRecordWorld(t)
	phone, laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil), world.shareDevice(3, nil)
	if desktop.sidecarId.Cmp(laptop.sidecarId) < 0 {
		laptop, desktop = desktop, laptop
	}
	world.admit(laptop.testRecordDevice)
	world.admit(desktop.testRecordDevice)
	ref := phone.write(testRecordNote(nil, "the violet key"))[0]
	for _, device := range []*testShareDevice{laptop, desktop} {
		if err := device.list.JoinKeysForTest(phone.list); err != nil {
			t.Fatal(err)
		}
	}
	phone.redact("violet key")
	phone.step()
	desktop.step()
	desktop.step()
	if entry := desktop.shown(ref.EntryId); entry.State != sidecar.RecordEntryLive {
		t.Fatalf("the second admin rewrote before its turn: %s", entry.State)
	}
	world.clock.Advance(sidecar.DefaultScrubSettings().RewriteTakeoverTimeout)
	testShareSettle(2, desktop)
	entry := desktop.shown(ref.EntryId)
	if entry.State != sidecar.RecordEntryRedacted || entry.Redacted.WriterSidecarId != desktop.sidecarId || strings.Contains(testShareNote(t, entry), "violet") {
		t.Fatalf("the second admin did not take over: %s", entry.State)
	}
	testShareSettle(4, phone, laptop, desktop)
	replacements := 0
	for _, device := range []*testShareDevice{phone, laptop, desktop} {
		for _, stored := range world.storedEntries(device.sidecarId) {
			if sidecar.RecordKind(stored.header.GetKind()) == sidecar.RecordKindRedacted {
				replacements += 1
			}
		}
		if progress := device.progress(); !progress.Done {
			t.Fatalf("after both came back: %+v", progress)
		}
	}
	if replacements != 1 {
		t.Fatalf("%d replacements of one entry", replacements)
	}
	testShareAlarms(t, phone.testRecordDevice, laptop.testRecordDevice, desktop.testRecordDevice)
}

// An erasure the device was stopped before is finished from the vault alone: the replacement names it, and until it is
// done nothing says that the value is gone.
func TestRedactionRewriteFinishesAStoppedErasure(t *testing.T) {
	world := newTestRecordWorld(t)
	device, tap := world.eraserDevice()
	list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	laptop := &testShareDevice{testRecordDevice: device, list: list, record: device.open()}
	laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
	ref := laptop.write(testRecordNote(nil, "the violet key"))[0]
	if err := list.JoinKeysForTest(list); err != nil {
		t.Fatal(err)
	}
	laptop.redact("violet key")
	func() {
		tap.stateLock.Lock()
		defer tap.stateLock.Unlock()
		tap.failDepositRefs = 1
	}()
	stopped := false
	for range 4 {
		if _, err := laptop.share.Step(t.Context()); err != nil {
			if !errors.Is(err, errTestEraseKilled) {
				t.Fatal(err)
			}
			stopped = true
			break
		}
	}
	if !stopped {
		t.Fatal("no erasure met the fault")
	}
	if progress := laptop.progress(); progress != nil && progress.Done || !laptop.view().HistoryRewritePending {
		t.Fatal("a stopped erasure counts as done")
	}
	// another process of the device, which knows nothing of the first but what the vault and its store hold
	laptop.record = laptop.open()
	laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
	testShareSettle(4, laptop)
	if progress := laptop.progress(); !progress.Done {
		t.Fatalf("after the restart: %+v", progress)
	}
	if entry := laptop.shown(ref.EntryId); entry.State != sidecar.RecordEntryRedacted {
		t.Fatalf("the entry reads %s", entry.State)
	}
	world.requireGone("violet key", laptop)
}

// A prompt is saved as its program, so a value the person typed goes from every version of it, and the program stays
// theirs: it reads on every device with the marker, no longer trusted, and takes a further version. Trust given of the
// new words holds.
func TestRedactionRewriteOfAProgram(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	const value = "orchard-7f3a9c-north"
	store, other := testOpenProgramStore(t, laptop.record), testOpenProgramStore(t, phone.record)
	program := testVaultProgram()
	program.Agents[0].Spec.Instructions = "open with " + value
	first := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	program.Name, program.Favorite = "Opens with "+value, true
	saved := testPutVaultProgram(t, store, program, &first.EntryId, sidecar.RecordSourceApprover)
	if err := laptop.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, err := sidecar.ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	written, err := store.Get(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	made, err := sidecar.ProgramExportCreatedForTest(t.Context(), store, world.vaultId, written)
	if err != nil {
		t.Fatal(err)
	}
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.redact(value)
	testShareSettle(5, laptop, phone)
	if progress := phone.progress(); progress == nil || progress.Text() != "Redacted from 2 places on 2 devices" {
		t.Fatalf("the redaction ends as %+v", progress)
	}
	world.requireGone(value, laptop, phone)
	for _, reads := range []*sidecar.ProgramStore{store, other} {
		version, err := reads.Get(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		shown := version.Program
		if version.EntryId != saved.EntryId || !shown.Favorite || shown.Trusted || !strings.HasPrefix(shown.Name, "Opens with [REDACTED:redact:") ||
			!strings.HasPrefix(shown.Agents[0].Spec.Instructions, "open with [REDACTED:redact:") {
			t.Fatalf("the program reads %+v", shown)
		}
		if after, err := sidecar.ProgramManifestSha256(shown); err != nil || after == before {
			t.Fatalf("an approval of the old words covers the new ones: %v", err)
		}
		// an export of it still finds its first version, whose words went
		if created, err := sidecar.ProgramExportCreatedForTest(t.Context(), reads, world.vaultId, version); err != nil || !created.Equal(made) {
			t.Fatalf("the rewritten program was made at %s, want %s: %v", created, made, err)
		}
	}
	version, err := other.Get(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	again := *version.Program
	again.Trusted = true
	trusted := testPutVaultProgram(t, other, &again, &version.EntryId, sidecar.RecordSourceApprover)
	if err := phone.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if version, err := store.Get(t.Context(), program.Id); err != nil || version.EntryId != trusted.EntryId || !version.Program.Trusted {
		t.Fatalf("a version after the redaction reads %+v, %v", version, err)
	}
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
}

// An entry of a kind no replacement takes keeps the redaction open, and says so.
func TestRedactionRewriteNamesWhatItLeaves(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop := world.shareDevice(1, nil)
	world.admit(laptop.testRecordDevice)
	text := []byte("please look at the violet key")
	laptop.write(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindSupportMessage, Source: sidecar.RecordSourceObserved, NoSession: true,
		Body: &protocol.SupportMessageBody{Direction: 1, Product: "urnetwork", ClientRef: sidecar.NewId().Bytes(), Text: string(text),
			DisclosureVersion: 1, BodySha256: bytes.Repeat([]byte{7}, 32), BodyBytes: uint64(len(text))},
	}, testRecordNote(nil, "the violet key"))
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.redact("violet key")
	left := false
	for range 3 {
		_, err := laptop.share.Step(t.Context())
		if err != nil && !errors.Is(err, sidecar.ErrRedactionHistoryLeft) {
			t.Fatal(err)
		}
		left = left || err != nil
	}
	progress := laptop.progress()
	if !left || progress == nil || progress.Done || progress.LeftCount != 1 || progress.Text() != "Redacting: 1 place cannot be rewritten" || !laptop.view().HistoryRewritePending {
		t.Fatalf("a place nothing can rewrite: %+v", progress)
	}
}

// §37.9's reasoning row: a provider's encrypted reasoning goes from every entry of a run at or after the first that held
// the value, and stays in those before it and in other runs.
func TestRedactionRewriteDropsLaterReasoning(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop := world.shareDevice(1, nil)
	world.admit(laptop.testRecordDevice)
	runId, otherId := sidecar.NewId(), sidecar.NewId()
	world.runs.StartRun(runId)
	world.runs.StartRun(otherId)
	lines := func(runId sidecar.Id, first uint64, text string) *sidecar.RecordDraft {
		return &sidecar.RecordDraft{Kind: sidecar.RecordKindTranscript, Source: sidecar.RecordSourceHook, RunId: &runId,
			Body: &protocol.TranscriptBody{FirstLine: first, LineCount: 1, Lines: []byte(text + "\n")}}
	}
	const reasoning = `{"encrypted_content":"b3BhcXVl","type":"reasoning"}`
	refs := []*sidecar.RecordEntryRef{}
	for _, draft := range []*sidecar.RecordDraft{
		lines(runId, 1, reasoning), lines(runId, 2, `{"text":"the violet key"}`), lines(runId, 3, reasoning), lines(otherId, 1, reasoning),
	} {
		refs = append(refs, laptop.write(draft)...)
		world.clock.Advance(time.Second)
	}
	if err := laptop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	laptop.redact("violet key")
	testShareSettle(4, laptop)
	for index, ref := range refs {
		entry := laptop.shown(ref.EntryId)
		body := &protocol.TranscriptBody{}
		if err := proto.Unmarshal(entry.BodyBytes(), body); err != nil {
			t.Fatal(err)
		}
		held := bytes.Contains(body.GetLines(), []byte("b3BhcXVl"))
		if want := index == 0 || index == 3; held != want || (entry.State == sidecar.RecordEntryLive) != want {
			t.Fatalf("line %d reads %s: %s", index, entry.State, body.GetLines())
		}
	}
	if progress := laptop.progress(); !progress.Done || progress.PlaceCount != 1 {
		t.Fatalf("the redaction ends as %+v", progress)
	}
}

// §37.9's reads row over a session: a prompt, a result kept as a part and the answer that repeats the value are
// rewritten on the vault, so another device's view of the run holds the marker in each and finds no node invalid; the
// call's rebuild shows the markers and is unverifiable, never an alarm.
func TestRedactionRewriteOfASession(t *testing.T) {
	session := newTestSessionJournalWorld(t, nil, nil)
	world := session.world
	const value = "orchard-7f3a9c-north"
	recorder := newTestSessionRecorder(t, session)
	system := recorder.message("", testSessionRebuildSystem("Read."), "")
	prompt := recorder.message(system, testSessionRebuildUser("Is "+value+" in big.txt?"), "")
	asked := recorder.message(prompt, testSessionRebuildAssistant("", "", &sidecar.HarnessPiToolCall{Id: "call_b", Name: "evs_read", Arguments: json.RawMessage(`{"path":"big.txt"}`)}), "")
	large := strings.Repeat("a large line\n", 1000) + "it says " + value + "\n" + strings.Repeat("a large line\n", 1000)
	result := recorder.message(asked, testSessionRebuildResult("call_b", "evs_read", large), "")
	recorder.call(result, system)
	answer := recorder.message(result, testSessionRebuildAssistant("Yes: "+value, ""), "")
	recorder.message(answer, testSessionRebuildUser("Thanks."), "")
	if err := session.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, _, before := session.openOn(t, recorder.run.RunId)
	if rebuilt := testSessionRebuildCall(t, before, 1); rebuilt.Check != sidecar.SessionCheckVerified {
		t.Fatalf("the call before the redaction: %s (%s)", rebuilt.Check, rebuilt.Fault)
	}

	// the device that journaled the run redacts, and is the vault's admin
	world.admit(session.device)
	list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	laptop := &testShareDevice{testRecordDevice: session.device, list: list, record: session.record}
	laptop.share = sidecar.NewScrubShareForTest(laptop.record, list, func() error { return nil })
	if err := list.JoinKeysForTest(list); err != nil {
		t.Fatal(err)
	}
	laptop.redact(value)
	testShareSettle(4, laptop)
	if progress := laptop.progress(); progress.LeftCount != 0 || progress.PlaceCount != 3 {
		t.Fatalf("the redaction ends as %+v", progress)
	}
	world.requireGone(value, laptop)

	reading, read, view := session.openOn(t, recorder.run.RunId)
	requireSharePage(t, "after the redaction", read, view)
	redacted := 0
	for _, node := range view.Nodes {
		if node.Invalid != nil || node.Body == nil {
			t.Fatalf("a node reads %s: %v", node.State, node.Invalid)
		}
		if bytes.Contains(node.Body.GetItem(), []byte(value)) {
			t.Fatal("a node still holds the value")
		}
		for pointer, part := range node.PartBytes {
			if bytes.Contains(part, []byte(value)) {
				t.Fatalf("the part at %s still holds the value", pointer)
			}
		}
		if node.State == sidecar.RecordEntryRedacted {
			redacted += 1
			if len(node.Body.GetParts()) != len(node.PartBytes) {
				t.Fatalf("a rewritten node names %d parts and holds %d", len(node.Body.GetParts()), len(node.PartBytes))
			}
		}
	}
	if redacted != 3 {
		t.Fatalf("%d nodes read redacted, not the prompt, the result and the answer", redacted)
	}
	rebuilt := testSessionRebuildCall(t, view, 1)
	if rebuilt.Check != sidecar.SessionCheckUnverifiable || rebuilt.Fault != "" || rebuilt.Request == nil {
		t.Fatalf("the call after the redaction: %s (%s)", rebuilt.Check, rebuilt.Fault)
	}
	shown := ""
	for _, message := range rebuilt.Request.Messages {
		shown += message.Text() + "\n"
	}
	if strings.Contains(shown, value) || strings.Count(shown, "[REDACTED:redact:") != 2 {
		t.Fatalf("the rebuild shows %d markers", strings.Count(shown, "[REDACTED:redact:"))
	}
	testShareAlarms(t, reading, session.device)
}

// An enclave of the person's agents holds their history and follows their list (DESIGN-COMPUTE §37.6). What a device
// decided holds in what it seals from then on: a value no rule finds is its marker, and one the person kept goes as
// written, while it asks nothing and decides nothing. The redaction waits until it confirmed that it took the decision
// and dropped the bodies, and it writes nothing else of a redaction.
func TestRedactionWaitsForAnEnclave(t *testing.T) {
	const value = "violet-lantern"
	world := newTestRecordWorld(t)
	laptop, enclave := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	for _, device := range []*testShareDevice{laptop, enclave} {
		device.record.Bind(device.tap, func() sidecar.RecordAuthView {
			return sidecar.ScrubEnclaveAuthForTest(world.auth.Tip(), world.memberId, world.vaultId, enclave.sidecarId)
		})
		if err := device.record.PrepareDirectWrites(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	enclave.list.FollowForTest()
	runId, kept, met := sidecar.NewId(), testShareToken(3), testShareToken(4)
	note := laptop.write(testRecordNote(nil, "the door takes "+value))[0]
	if text := testShareNote(t, enclave.shown(note.EntryId)); !strings.Contains(text, value) {
		t.Fatalf("the enclave holds %q", text)
	}
	laptop.seal("take "+kept, runId)
	laptop.decide(sidecar.RedactionAnswerKeep)
	laptop.redact(value)
	redactedId := ""
	for _, entry := range laptop.view().Entries {
		if entry.State == sidecar.RedactionStateRedact {
			redactedId = entry.Id
		}
	}
	reached := func() *sidecar.RedactionProgress { return laptop.view().Progress[redactedId] }
	if err := enclave.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	testShareSettle(4, laptop)
	progress := reached()
	if progress == nil || progress.Done || progress.DeviceCount != 2 || len(progress.WaitingFor) != 1 || progress.WaitingFor[0].SidecarId != enclave.sidecarId {
		t.Fatalf("before the enclave's word: %+v", progress)
	}
	if sealed := enclave.seal("take "+kept, runId); strings.Contains(sealed, kept) {
		t.Fatalf("before the enclave took any decision it sealed %q", sealed)
	}
	testShareSettle(3, enclave, laptop)
	if progress := reached(); !progress.Done || progress.Text() != "Redacted from 1 place on 2 devices" {
		t.Fatalf("after the enclave's word: %+v", progress)
	}
	if sealed := enclave.seal(value+", "+kept+", "+met, runId); strings.Contains(sealed, value) || !strings.Contains(sealed, "[REDACTED:redact:") ||
		!strings.Contains(sealed, kept) || strings.Contains(sealed, met) {
		t.Fatalf("the enclave seals %q", sealed)
	}
	if view := enclave.view(); len(view.Entries) != 2 || len(view.Asks) != 0 {
		t.Fatalf("the enclave holds %d entries and %d questions", len(view.Entries), len(view.Asks))
	}
	if _, err := enclave.list.Decide([]*sidecar.RedactionDecision{{EntryId: redactedId, Answer: sidecar.RedactionAnswerKeep}}); !errors.Is(err, sidecar.ErrRedactionsTagged) {
		t.Fatalf("the enclave decides: %v", err)
	}
	if _, err := enclave.list.Redact([]byte("another lantern")); !errors.Is(err, sidecar.ErrRedactionsTagged) {
		t.Fatalf("the enclave redacts: %v", err)
	}
	decisionIds, erasureIds := 0, 0
	for _, stored := range world.storedEntries(enclave.sidecarId) {
		if sidecar.RecordKind(stored.header.GetKind()) != sidecar.RecordKindRedactionConfirm {
			t.Errorf("the enclave wrote a %s", sidecar.RecordKind(stored.header.GetKind()))
			continue
		}
		body := &protocol.RedactionConfirmBody{}
		if err := proto.Unmarshal(stored.body, body); err != nil || len(body.GetSweeps()) != 0 {
			t.Errorf("the enclave confirms %+v, %v", body, err)
		}
		decisionIds, erasureIds = decisionIds+len(body.GetDecisionIds()), erasureIds+len(body.GetErasureIds())
	}
	if decisionIds != 1 || erasureIds != 1 {
		t.Errorf("the enclave confirmed %d decisions and %d erasures", decisionIds, erasureIds)
	}
	if entry := enclave.shown(note.EntryId); entry.State != sidecar.RecordEntryRedacted && entry.State != sidecar.RecordEntryErased || bytes.Contains(entry.BodyBytes(), []byte(value)) {
		t.Errorf("the enclave still reads the entry as %v", entry.State)
	}
	testShareAlarms(t, laptop.testRecordDevice, enclave.testRecordDevice)
}
