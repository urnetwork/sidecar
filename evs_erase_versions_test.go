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
	if err := device.vault.DeleteVaultEntry(ctx, entryId); !errors.Is(err, ErrEvsSlotKeysIncomplete) {
		t.Fatalf("the delete of a history that ends short: %v", err)
	}
	if store.file(path) == nil || slices.ContainsFunc(store.committedErasures(), func(erasure *EvsErasure) bool { return erasure.Complete }) {
		t.Fatal("a deletion that didn't reach the first version was said complete")
	}
	store.withheldBelow = 0
	if err := device.vault.ResumeVaultDeletions(ctx); err != nil || len(store.openableVersions(path)) != 0 || store.file(path) != nil {
		t.Fatalf("the resume with the history whole: %v, %d open", err, len(store.openableVersions(path)))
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
	for range 600 {
		slotId := NewId()
		world.eraseStore.holdSlot(slotId)
		deposit.olderSlotIds = append(deposit.olderSlotIds, slotId)
	}
	lost := testEraseLoseAfter(world.eraseStore.mailVaultTestStore, 3)
	erasure, err := world.eraser().Erase(ctx, month, []Id{bodyId, deposit.id})
	if !errors.Is(err, lost) || erasure == nil || erasure.State != MailErasureRewriting {
		t.Fatalf("the erasure that lost its fourth ERASE: %+v, %v", erasure, err)
	}
	world.eraseStore.beforeErase = nil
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
