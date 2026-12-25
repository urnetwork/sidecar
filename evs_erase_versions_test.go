// Erasures of paths of more versions than one History answers (evs_erase_versions.go), over the in-memory stores mail's
// erasures run on: each destroys every key, in ERASEs of a portion each, goes on after a restart where the last ERASE
// ended, takes what is written meanwhile, and says complete in the last alone.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const testEraseVersionCount = 1100

// Writes path until it has count versions, each under a slot of its own.
func testEraseWriteVersions(t *testing.T, store *mailVaultTestStore, path string, count int) {
	t.Helper()
	store.vaultLock.Lock()
	store.chainLength = 1
	store.vaultLock.Unlock()
	version := uint64(0)
	if file := store.file(path); file != nil {
		version = file.version
	}
	for number := range count {
		versions, err := store.Write(t.Context(), []*mailStoreWrite{{Path: path, Content: fmt.Appendf(nil, "synthetic %d", number), IfVersion: version}})
		if err != nil {
			t.Fatal(err)
		}
		version = versions[0]
	}
}

// Loses every ERASE after the first count, as a device that dies there does, until it is cleared.
func testEraseLoseAfter(store *mailVaultTestStore, count int) error {
	lost := errors.New("an ERASE lost with its device")
	store.beforeErase = func(args *EvsEraseArgs) error {
		if count -= 1; count < 0 {
			return lost
		}
		return nil
	}
	return lost
}

// Only the last ERASE says complete, none names more keys than most, and none names one a second time.
func testErasePortionsOf(t *testing.T, erasures []*EvsErasure, most int) {
	t.Helper()
	named := map[EvsErasedKey]bool{}
	for index, erasure := range erasures {
		if erasure.Complete != (index == len(erasures)-1) || most < len(erasure.Keys) {
			t.Fatalf("ERASE %d of %d names %d keys and says complete %t", index+1, len(erasures), len(erasure.Keys), erasure.Complete)
		}
		for _, key := range erasure.Keys {
			if named[*key] {
				t.Fatalf("ERASE %d names a key an earlier one destroyed", index+1)
			}
			named[*key] = true
		}
	}
}

func TestEvsEraseNoteCarriesAStretch(t *testing.T) {
	erasureId := evsTestId("erasure")
	stretch := &evsErasedStretch{
		refId: evsTestId("ref"), path: "m/202612/ab/a message", newestVersion: 900, newestPushId: evsTestId("newest"),
		oldestVersion: 645, oldestPushId: evsTestId("oldest"),
	}
	callerNote := []byte("m/202612/ab/a message")
	for _, complete := range []bool{false, true} {
		note := evsEraseNote(erasureId, complete, stretch, callerNote)
		id, readComplete, readStretch, rest, err := parseEvsEraseNote(note)
		if err != nil || id != erasureId || readComplete != complete || readStretch == nil || *readStretch != *stretch || !bytes.Equal(rest, callerNote) {
			t.Fatalf("a note with a stretch reads %v %t %+v %q: %v", id, readComplete, readStretch, rest, err)
		}
		// the caller's bytes are the same with it and without
		if _, _, publicNote, err := ParseEvsEraseNote(note); err != nil || !bytes.Equal(publicNote, callerNote) {
			t.Fatalf("the caller's note reads %q: %v", publicNote, err)
		}
		for length := evsErasureNoteHeaderByteCount; length < len(note)-len(callerNote); length += 1 {
			if _, _, _, _, err := parseEvsEraseNote(note[:length]); !errors.Is(err, ErrEvsEntryRefused) {
				t.Fatalf("a note cut at %d bytes: %v", length, err)
			}
		}
	}
	plain := EvsEraseNote(erasureId, true, callerNote)
	if len(plain) != evsErasureNoteHeaderByteCount+len(callerNote) || plain[evsErasureNoteIdByteCount] != 1 {
		t.Fatalf("a note without a stretch: %x", plain)
	}
	reversed := *stretch
	reversed.newestVersion, reversed.oldestVersion = stretch.oldestVersion, stretch.newestVersion
	if _, _, _, _, err := parseEvsEraseNote(evsEraseNote(erasureId, false, &reversed, nil)); !errors.Is(err, ErrEvsEntryRefused) {
		t.Fatalf("a stretch whose oldest version is its newest: %v", err)
	}
}

// A note with a flag of a newer version names the missing feature and the repo, whichever flags this version knows stand
// beside it, and never reads as damage: a member who updated late is told to update, not that the repo was tampered with.
func TestEvsEraseNoteOfANewerVersionNamesTheMissingFeature(t *testing.T) {
	repoId := evsTestId("repo")
	for _, flags := range []byte{4, 4 | evsErasureNoteComplete, 128 | evsErasureNoteStretch | evsErasureNoteComplete} {
		note := EvsEraseNote(evsTestId("erasure"), false, []byte("what a newer version says"))
		note[evsErasureNoteIdByteCount] = flags
		unknown := flags &^ (evsErasureNoteComplete | evsErasureNoteStretch)
		err := (&EvsErasure{}).openNote(repoId, note)
		var newer *EvsErasureNoteNewerError
		if !errors.As(err, &newer) || newer.RepoId != repoId || newer.Flags != unknown || errors.Is(err, ErrEvsEntryRefused) {
			t.Fatalf("a note with flags %#x: %v", flags, err)
		}
		text := err.Error()
		if !strings.Contains(text, repoId.String()) || !strings.Contains(text, fmt.Sprintf("erasure note flag 0x%02x", unknown)) || !strings.Contains(text, "update ur") {
			t.Fatalf("a note with flags %#x says %q", flags, text)
		}
		if _, _, _, err := ParseEvsEraseNote(note); !errors.As(err, &newer) || strings.Contains(err.Error(), "repo") {
			t.Fatalf("a note with flags %#x and no repo: %v", flags, err)
		}
	}
}

// A vault entry of 1,100 versions is deleted across a crash after its second ERASE, while another device writes it: the
// first ERASE already ends its reading, and the path goes only when every key has.
func TestMailVaultDeletesAnEntryOfManyVersions(t *testing.T) {
	ctx := t.Context()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entry, err := device.vault.PutVaultEntry(ctx, testMailVaultEntry("shop@otter-4821.acme.root.example", "a password"))
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := IdFromBytes(entry.GetEntryId())
	path := MailVaultPath(entryId)
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	lost := testEraseLoseAfter(store, 2)
	if err := device.vault.DeleteVaultEntry(ctx, entryId); !errors.Is(err, lost) {
		t.Fatalf("the delete that lost its third ERASE: %v", err)
	}
	store.beforeErase = nil
	if openable := store.openableVersions(path); len(openable) != testEraseVersionCount+1-512 || store.file(path) == nil {
		t.Fatalf("%d versions open after two ERASEs", len(openable))
	}
	for _, erasure := range store.committedErasures() {
		if erasure.Complete || string(erasure.Note) != path {
			t.Fatalf("an ERASE of the open deletion: complete %t, note %q", erasure.Complete, erasure.Note)
		}
	}
	other := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	if entries, err := other.vault.VaultEntries(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("the other device lists %v, %v", entries, err)
	}
	// written before the resume, and again between its walk and its removal
	testEraseWriteVersions(t, store, path, 3)
	store.beforeRemove = func() { testEraseWriteVersions(t, store, path, 2) }
	store.pageCount = 0
	if err := other.vault.ResumeVaultDeletions(ctx); err != nil {
		t.Fatal(err)
	}
	if openable := store.openableVersions(path); len(openable) != 0 || store.file(path) != nil {
		t.Fatalf("%d versions open after the resume, the path standing %t", len(openable), store.file(path) != nil)
	}
	erasures := store.committedErasures()
	named := map[EvsErasedKey]bool{}
	for index, erasure := range erasures {
		if erasure.ErasureId != erasures[0].ErasureId || 256 < len(erasure.Keys) {
			t.Fatalf("ERASE %d of erasure %s names %d keys", index+1, erasure.ErasureId, len(erasure.Keys))
		}
		for _, key := range erasure.Keys {
			named[*key] = true
		}
	}
	if !erasures[len(erasures)-1].Complete || len(named) != testEraseVersionCount+1+5 {
		t.Fatalf("%d keys named, the last ERASE says complete %t", len(named), erasures[len(erasures)-1].Complete)
	}
	// 1,106 versions are 5 pages, walked once for the resume and once for the race, but for what the two ERASEs took
	if 9 < store.pageCount {
		t.Errorf("the resume read %d pages", store.pageCount)
	}
}

// An entry whose oldest versions evs doesn't read is never said deleted: the keys the walk came to are gone, the path
// stands, and no ERASE says complete.
func TestMailVaultDeleteStaysOpenWhereItsHistoryEndsShort(t *testing.T) {
	ctx := t.Context()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entry, err := device.vault.PutVaultEntry(ctx, testMailVaultEntry("shop@otter-4821.acme.root.example", "a password"))
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := IdFromBytes(entry.GetEntryId())
	path := MailVaultPath(entryId)
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	store.withheldBelow = 100
	states := []*SidecarErasure{}
	device.vault.progress = func(erasure *SidecarErasure) { states = append(states, erasure) }
	stays := func(err error) {
		t.Helper()
		lastTry := device.clock.now
		if !errors.Is(err, ErrMailVaultPartLeft) || !errors.Is(err, ErrEvsSlotKeysIncomplete) || !strings.Contains(err.Error(), "last tried "+lastTry.UTC().Format("2006-01-02 15:04 UTC")) {
			t.Fatalf("the delete of a history that ends short: %v", err)
		}
		if standing := states[len(states)-1]; standing.State != SidecarErasureRewriting || !standing.Unreached.Equal(lastTry) {
			t.Fatalf("its state: %+v, the try at %s", standing, lastTry)
		}
		if store.file(path) == nil || slices.ContainsFunc(store.committedErasures(), func(erasure *EvsErasure) bool { return erasure.Complete }) {
			t.Fatal("a deletion that didn't reach the first version was said complete")
		}
	}
	stays(device.vault.DeleteVaultEntry(ctx, entryId))
	// what evs shows is gone, the last page the walk read and the portion it was in with it
	openable := store.openableVersions(path)
	if len(openable) == 0 || 256 <= len(openable) {
		t.Fatalf("%d versions open after the delete", len(openable))
	}
	// the ingestor's passes go on with it, once by what stands and then by what is open
	for range 2 {
		device.clock.now = device.clock.now.Add(time.Hour)
		stays(device.vault.ResumeOpenDeletions(ctx))
	}
	store.withheldBelow = 0
	if err := device.vault.ResumeOpenDeletions(ctx); err != nil || len(store.openableVersions(path)) != 0 || store.file(path) != nil {
		t.Fatalf("the resume with the history whole: %v, %d open", err, len(store.openableVersions(path)))
	}
	if standing := states[len(states)-1]; standing.State != SidecarErasureDone || !standing.Unreached.IsZero() {
		t.Fatalf("the state at the end: %+v", standing)
	}
	count := len(states)
	if err := device.vault.ResumeOpenDeletions(ctx); err != nil || len(states) != count {
		t.Fatalf("a pass with nothing open: %v, %d more states", err, len(states)-count)
	}
}

// A deletion ends while somebody writes the entry faster than its portions go: it takes every version that stood when it
// began, says so of them, and leaves the later ones to the next try, which does the same.
func TestMailVaultDeleteEndsUnderAWriterWhoNeverStops(t *testing.T) {
	ctx := t.Context()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	entry, err := device.vault.PutVaultEntry(ctx, testMailVaultEntry("shop@otter-4821.acme.root.example", "a password"))
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := IdFromBytes(entry.GetEntryId())
	path := MailVaultPath(entryId)
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	store.beforeErase = func(args *EvsEraseArgs) error {
		testEraseWriteVersions(t, store, path, 300)
		return nil
	}
	var beforeRemove func()
	beforeRemove = func() {
		testEraseWriteVersions(t, store, path, 1)
		store.beforeRemove = beforeRemove
	}
	store.beforeRemove = beforeRemove
	for try, call := range []func() error{
		func() error { return device.vault.DeleteVaultEntry(ctx, entryId) },
		func() error { return device.vault.ResumeOpenDeletions(ctx) },
	} {
		standing, before := store.file(path).version, len(store.committedErasures())
		openCount := len(store.openableVersions(path))
		if err := call(); !errors.Is(err, ErrEvsEraseOutrun) {
			t.Fatalf("try %d: %v", try+1, err)
		}
		erasures := store.committedErasures()[before:]
		if most := (openCount + 255) / 256; len(erasures) != most || !erasures[len(erasures)-1].Complete {
			t.Fatalf("try %d sent %d ERASEs for %d versions, the last saying complete %t", try+1, len(erasures), openCount, erasures[len(erasures)-1].Complete)
		}
		if openable := store.openableVersions(path); len(openable) == 0 || slices.Min(openable) <= standing {
			t.Fatalf("try %d left version %d open, %d stood when it began", try+1, slices.Min(openable), standing)
		}
	}
	store.beforeErase, store.beforeRemove = nil, nil
	if err := device.vault.ResumeOpenDeletions(ctx); err != nil || len(store.openableVersions(path)) != 0 || store.file(path) != nil {
		t.Fatalf("the try once the writer stopped: %v, %d open", err, len(store.openableVersions(path)))
	}
}

// Going on after a restart needs no second confirmation and takes only the entry the person confirmed: a login made
// again for the same address, by the same person, has an id of its own and stays, and nothing takes the deleted id.
func TestMailVaultResumeTakesOnlyTheConfirmedEntry(t *testing.T) {
	ctx := t.Context()
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	const address = "shop@otter-4821.acme.root.example"
	entry, err := device.vault.PutVaultEntry(ctx, testMailVaultEntry(address, "a password"))
	if err != nil {
		t.Fatal(err)
	}
	entryId, _ := IdFromBytes(entry.GetEntryId())
	testEraseWriteVersions(t, store, MailVaultPath(entryId), testEraseVersionCount)
	lost := testEraseLoseAfter(store, 1)
	if err := device.vault.DeleteVaultEntry(ctx, entryId); !errors.Is(err, lost) {
		t.Fatalf("the delete that lost its second ERASE: %v", err)
	}
	store.beforeErase = nil
	restarted := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	again, err := restarted.vault.PutVaultEntry(ctx, testMailVaultEntry(address, "another password"))
	if err != nil {
		t.Fatal(err)
	}
	taken := testMailVaultEntry(address, "a third password")
	taken.EntryId = entryId.Bytes()
	if _, err := restarted.vault.PutVaultEntry(ctx, taken); !errors.Is(err, ErrMailVaultEntryDeleted) {
		t.Fatalf("an entry under the deleted id: %v", err)
	}
	if err := restarted.vault.ResumeOpenDeletions(ctx); err != nil || len(store.openableVersions(MailVaultPath(entryId))) != 0 || store.file(MailVaultPath(entryId)) != nil {
		t.Fatalf("the resume: %v", err)
	}
	entries, err := restarted.vault.VaultEntries(ctx)
	if err != nil || len(entries) != 1 || !bytes.Equal(entries[0].GetEntryId(), again.GetEntryId()) || entries[0].GetPassword() != "another password" {
		t.Fatalf("the entries after the resume: %v, %v", entries, err)
	}
}

// Two messages, one of 1,100 versions and one whose deposit was written over 600 times, are erased together: the first
// ERASE ends the reading of both, and a restart destroys the rest, a body written meanwhile included.
func TestMailEraseTakesMessagesOfManyVersions(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	month, bodyId := world.month, NewId()
	path := MailMessagePath(month, bodyId)
	testEraseWriteVersions(t, world.eraseStore.mailVaultTestStore, path, testEraseVersionCount)
	deposit := world.depositMessage(testMailIngestMessage("A deposit written over", "body"))
	world.writeDepositAgain(deposit, 600)
	lost := testEraseLoseAfter(world.eraseStore.mailVaultTestStore, 3)
	erasure, err := world.eraser().Erase(ctx, month, []Id{bodyId, deposit.id})
	if !errors.Is(err, lost) || erasure == nil || erasure.State != MailErasureRewriting {
		t.Fatalf("the erasure that lost its fourth ERASE: %+v, %v", erasure, err)
	}
	world.eraseStore.mailVaultTestStore.beforeErase = nil
	first := world.eraseStore.committedErasures()[0]
	named, _, ok := parseMailErasureNote(first.Note)
	if !ok || len(named) != 2 || first.Complete || 256 < len(first.Keys) || world.eraseStore.slotHeld(deposit.slotId) {
		t.Fatalf("the first ERASE names %d messages and %d keys, complete %t", len(named), len(first.Keys), first.Complete)
	}
	testEraseWriteVersions(t, world.eraseStore.mailVaultTestStore, path, 2)
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].ErasureId != erasure.ErasureId {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	if openable := world.eraseStore.openableVersions(path); len(openable) != 0 {
		t.Fatalf("%d versions open", len(openable))
	}
	for index, slotId := range append(slices.Clone(deposit.olderSlotIds), deposit.slotId) {
		if world.eraseStore.slotHeld(slotId) {
			t.Fatalf("version %d of the deposit is open", index+1)
		}
	}
	testErasePortionsOf(t, world.eraseStore.committedErasures(), 256)
	if again, err := world.eraser().Resume(ctx); err != nil || len(again) != 0 {
		t.Fatalf("a second resume: %+v, %v", again, err)
	}
}

// A depositor who never stops writing a deposit, and somebody who never stops writing the message, don't keep its erasure
// going: each call takes what stood when it began and ends, and the next takes the message's versions written since.
func TestMailEraseEndsUnderWritersWhoNeverStop(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	month := world.month
	deposit := world.depositMessage(testMailIngestMessage("A deposit written over", "body"))
	path := MailMessagePath(month, deposit.id)
	store := world.eraseStore.mailVaultTestStore
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	world.writeDepositAgain(deposit, 600)
	standingSlotIds := append(slices.Clone(deposit.olderSlotIds), deposit.slotId)
	store.beforeErase = func(args *EvsEraseArgs) error {
		world.writeDepositAgain(deposit, 300)
		testEraseWriteVersions(t, store, path, 300)
		return nil
	}
	standing := store.file(path).version
	// the first ERASE names both, so its walks are taken up again, no version of theirs twice
	erasure, err := world.eraser().Erase(ctx, month, []Id{deposit.id})
	if err != nil || len(store.committedErasures()) > 1+(testEraseVersionCount+601+2*300+255)/256 {
		t.Fatalf("the erasure: %+v, %d ERASEs, %v", erasure, len(store.committedErasures()), err)
	}
	for index, slotId := range standingSlotIds {
		if world.eraseStore.slotHeld(slotId) {
			t.Fatalf("version %d of the deposit, which stood when the erasure began, is open", index+1)
		}
	}
	if openable := store.openableVersions(path); len(openable) == 0 || slices.Min(openable) <= standing {
		t.Fatalf("version %d of the message is open, %d stood when the erasure began", slices.Min(openable), standing)
	}
	// each later call the same
	standing = store.file(path).version
	openCount, before := len(store.openableVersions(path)), len(store.committedErasures())
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].ErasureId != erasure.ErasureId || len(store.committedErasures())-before != (openCount+255)/256 {
		t.Fatalf("the resume: %+v, %d ERASEs for %d versions, %v", resumed, len(store.committedErasures())-before, openCount, err)
	}
	if openable := store.openableVersions(path); slices.Min(openable) <= standing {
		t.Fatalf("version %d of the message is open, %d stood when the resume began", slices.Min(openable), standing)
	}
	store.beforeErase = nil
	resumed, err = world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || len(store.openableVersions(path)) != 0 {
		t.Fatalf("the resume once the writers stopped: %+v, %d open, %v", resumed, len(store.openableVersions(path)), err)
	}
}

// A message whose oldest versions evs doesn't show is never said erased: what evs shows is gone, the erasure's state says
// a part is left and when it was tried last, and another message's erasure ends beside it. Once evs shows them it ends.
func TestMailEraseSaysWhichPartIsLeft(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Short", "Whole")
	path := MailMessagePath(world.month, ids[0])
	store := world.eraseStore.mailVaultTestStore
	testEraseWriteVersions(t, store, path, testEraseVersionCount)
	store.withheldPath, store.withheldBelow = path, 100
	erasure, err := world.eraser().Erase(ctx, world.month, ids[:1])
	if err != nil || erasure.State != MailErasureRewriting || !erasure.Unreached.Equal(world.clock.now) {
		t.Fatalf("the erasure of a history that ends short: %+v, %v", erasure, err)
	}
	openable := store.openableVersions(path)
	if len(openable) == 0 || 256 <= len(openable) {
		t.Fatalf("%d versions open", len(openable))
	}
	if slices.ContainsFunc(store.committedErasures(), func(row *EvsErasure) bool { return row.Complete }) {
		t.Fatal("an ERASE said complete with versions left")
	}
	// its row is gone from the index all the same
	if rowIds := world.rowIds(); slices.Contains(rowIds, ids[0]) || !slices.Contains(rowIds, ids[1]) {
		t.Fatalf("the rows left: %v", rowIds)
	}
	// another message's erasure, begun by a device that dies after its first ERASE
	lost := testEraseLoseAfter(store, 1)
	other, err := world.eraser().Erase(ctx, world.month, ids[1:])
	if !errors.Is(err, lost) || other == nil {
		t.Fatalf("the other erasure: %+v, %v", other, err)
	}
	store.beforeErase = nil
	world.clock.now = world.clock.now.Add(time.Hour)
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 2 || resumed[0].ErasureId != erasure.ErasureId || resumed[1].ErasureId != other.ErasureId {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	if resumed[0].State != MailErasureRewriting || !resumed[0].Unreached.Equal(world.clock.now) || resumed[1].State != MailErasureDone || !resumed[1].Unreached.IsZero() {
		t.Fatalf("the resume left %+v and %+v", resumed[0], resumed[1])
	}
	if raised := world.events[len(world.events)-2]; raised.ErasureId != erasure.ErasureId || raised.State != SidecarErasureRewriting || !raised.Unreached.Equal(world.clock.now) {
		t.Fatalf("the event of the one with a part left: %+v", raised)
	}
	store.withheldPath, store.withheldBelow = "", 0
	resumed, err = world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || !resumed[0].Unreached.IsZero() || len(store.openableVersions(path)) != 0 {
		t.Fatalf("the resume with the history whole: %+v, %d open, %v", resumed, len(store.openableVersions(path)), err)
	}
}

// An i/ segment whose oldest versions evs doesn't show keeps its rows, so no later try takes the erasure for ended, while
// its older versions evs does show go.
func TestMailEraseLeavesASegmentWhoseHistoryEndsShort(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Erase", "Keep")
	path := MailIndexPath(world.month, 0)
	content, _, err := world.eraseStore.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	store := world.eraseStore.mailVaultTestStore
	testEraseWriteVersions(t, store, path, testEraseVersionCount-1)
	if _, err := store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: store.file(path).version}}); err != nil {
		t.Fatal(err)
	}
	store.withheldPath, store.withheldBelow = path, 100
	standing := store.file(path).version
	erasure, err := world.eraser().Erase(ctx, world.month, ids[:1])
	if err != nil || erasure.State != MailErasureRewriting || erasure.SegmentsLeft != 1 || !erasure.Unreached.Equal(world.clock.now) {
		t.Fatalf("the erasure: %+v, %v", erasure, err)
	}
	openable := store.openableVersions(path)
	if len(world.eraseStore.closedPaths) != 0 || len(openable) < 2 || 257 < len(openable) || !slices.Contains(openable, standing) {
		t.Fatalf("%d CLOSUREs, %d versions of the segment open", len(world.eraseStore.closedPaths), len(openable))
	}
	store.withheldPath, store.withheldBelow = "", 0
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].SegmentsLeft != 0 || slices.Contains(world.rowIds(), ids[0]) {
		t.Fatalf("the resume with the history whole: %+v, %v", resumed, err)
	}
}

// An i/ segment of 1,100 versions is re-keyed: ERASEs before its CLOSURE destroy the older versions, all but a portion,
// the standing one stays readable until the CLOSURE, and a restart between two of them does not begin again.
func TestMailEraseRekeysASegmentOfManyVersions(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	ids := world.ingestMessages("Erase", "Keep")
	path := MailIndexPath(world.month, 0)
	content, _, err := world.eraseStore.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	store := world.eraseStore.mailVaultTestStore
	testEraseWriteVersions(t, store, path, testEraseVersionCount-1)
	if _, err := store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: store.file(path).version}}); err != nil {
		t.Fatal(err)
	}
	// the message's own ERASE, then two of the segment's older versions
	lost := testEraseLoseAfter(store, 3)
	erasure, err := world.eraser().Erase(ctx, world.month, ids[:1])
	if !errors.Is(err, lost) || erasure == nil || erasure.State != MailErasureRewriting {
		t.Fatalf("the erasure that lost its fourth ERASE: %+v, %v", erasure, err)
	}
	store.beforeErase = nil
	if standing, _, err := world.eraseStore.Read(ctx, path, mailIndexSegmentReadMaxByteCount); err != nil || !bytes.Equal(standing, content) {
		t.Fatalf("the segment before its CLOSURE: %v", err)
	}
	if len(world.eraseStore.closedPaths) != 0 {
		t.Fatal("a CLOSURE before the older versions' keys went")
	}
	resumed, err := world.eraser().Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	if openable := store.openableVersions(path); len(openable) != 1 || openable[0] != store.file(path).version {
		t.Fatalf("the versions open after the resume: %v", openable)
	}
	if closures := world.eraseStore.closures; len(closures) != 1 || 257 < len(closures[0].Keys) {
		t.Fatalf("%d CLOSUREs, the first listing %d keys", len(closures), len(closures[0].Keys))
	}
	testErasePortionsOf(t, world.eraseStore.committedErasures(), 257)
	listed, _, err := world.eraseStore.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if _, removedCount, err := mailSegmentWithout(listed, world.month, []mailErasedMessage{{Month: world.month, MessageId: ids[1]}}); err != nil || removedCount != 1 {
		t.Fatalf("the other message's row: %d, %v", removedCount, err)
	}
}

// A walk passes over a stretch only where the history shows both its ends, and only one of its own erasure or its own
// device: any other is walked as if no ERASE had said it.
func TestEvsEraseWalkBelievesOnlyAStretchTheHistoryShows(t *testing.T) {
	store := newMailVaultTestStore()
	const path = "m/202612/ab/a path"
	testEraseWriteVersions(t, store, path, 20)
	store.portionKeyCount = 4
	versions, err := store.Versions(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	erasureId, sidecarId, otherId := NewId(), NewId(), NewId()
	said := func(erasureId Id, eraserId Id, newest int, oldest int) *EvsErasure {
		return &EvsErasure{ErasureId: erasureId, EraserSidecarId: eraserId, stretch: &evsErasedStretch{
			path: path, newestVersion: versions[newest].Version, newestPushId: versions[newest].PushId,
			oldestVersion: versions[oldest].Version, oldestPushId: versions[oldest].PushId,
		}}
	}
	forged := said(erasureId, otherId, 2, 15)
	forged.stretch.oldestPushId = NewId()
	unvouched := said(erasureId, otherId, 2, 15)
	unvouched.Unchecked = true
	otherPath := said(erasureId, otherId, 2, 15)
	otherPath.stretch.path = "m/202612/ab/another path"
	for _, c := range []struct {
		name       string
		erasures   []*EvsErasure
		givenCount int
	}{
		{name: "none", givenCount: 20},
		{name: "its own erasure's", erasures: []*EvsErasure{said(erasureId, otherId, 2, 15)}, givenCount: 6},
		{name: "its own device's", erasures: []*EvsErasure{said(NewId(), sidecarId, 2, 15)}, givenCount: 6},
		{name: "the longest of two", erasures: []*EvsErasure{said(erasureId, otherId, 2, 5), said(erasureId, otherId, 2, 15)}, givenCount: 6},
		{name: "one after the other", erasures: []*EvsErasure{said(erasureId, otherId, 0, 9), said(erasureId, otherId, 10, 19)}, givenCount: 0},
		{name: "another device's of another erasure", erasures: []*EvsErasure{said(NewId(), otherId, 2, 15)}, givenCount: 20},
		{name: "one with an end the history doesn't show", erasures: []*EvsErasure{forged}, givenCount: 20},
		{name: "one that nobody here can vouch for", erasures: []*EvsErasure{unvouched}, givenCount: 20},
		{name: "another path's", erasures: []*EvsErasure{otherPath}, givenCount: 20},
	} {
		read := func(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) { return c.erasures, nil }
		walk := newMailEraseWalk(store, path, ErrMailNotShreddable, newEvsErasedStretches(erasureId, sidecarId, read))
		givenCount := 0
		for {
			version, err := walk.next(t.Context())
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if version == nil {
				break
			}
			givenCount += 1
		}
		if givenCount != c.givenCount {
			t.Errorf("%s: the walk gave %d versions, want %d", c.name, givenCount, c.givenCount)
		}
	}
}
