//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The page "Bring files back" over one device (storage_bring_back.go): what is picked, checked and let go of, what a kill
// leaves, and what the page refuses. The device reaches no storage here, so a comparison waits for it.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A phone whose person brings files back.
type storageBackTestPhone struct {
	*storageRestoreTestPhone
	loss *storageRestoreTestLoss
	// how many picked folders were let go of
	closedCount atomic.Int64
}

// A phone on the store of holderId, as newStorageRestoreTestPhoneAt has it, and the lost phone's export.
func newStorageBackTestPhone(t *testing.T, holderId *Id) *storageBackTestPhone {
	t.Helper()
	loss := newStorageRestoreTestLoss(t)
	return &storageBackTestPhone{storageRestoreTestPhone: newStorageRestoreTestPhoneAt(t, loss, holderId), loss: loss}
}

func (self *storageBackTestPhone) page() *StorageBringBackPage {
	self.t.Helper()
	page, err := self.sidecar.StorageBringBackPage(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return page
}

func (self *storageBackTestPhone) act(act *StorageBringBackAct) error {
	self.t.Helper()
	return self.sidecar.ActOnStorageBringBack(self.t.Context(), act, SidecarActConfirmed)
}

func (self *storageBackTestPhone) record() *storageBackRecord {
	self.t.Helper()
	record, err := self.sidecar.storageBackRecord()
	if err != nil {
		self.t.Fatal(err)
	}
	return record
}

func (self *storageBackTestPhone) setRecord(change func(record *storageBackRecord)) {
	self.t.Helper()
	if err := self.sidecar.updateStorageBackRecord(func(record *storageBackRecord) error { change(record); return nil }); err != nil {
		self.t.Fatal(err)
	}
}

// Waits until nothing runs, or what runs waits for the storage.
func (self *storageBackTestPhone) settle(step string) {
	self.t.Helper()
	back := self.sidecar.storageBack()
	awaitTestState(self.t, step, func() bool {
		back.stateLock.Lock()
		defer back.stateLock.Unlock()
		return back.work == nil || back.waits != StorageBringWaitsNone
	})
}

// Picks folder and waits for the check's end.
func (self *storageBackTestPhone) check(folder StorageFolder) {
	self.t.Helper()
	if err := self.act(&StorageBringBackAct{Act: StorageBringBackActCheck, Folder: folder, Close: func() { self.closedCount.Add(1) }}); err != nil {
		self.t.Fatal(err)
	}
	self.settle("the check's end")
}

// The app killed and opened again, and what its start goes on with done, or waiting.
func (self *storageBackTestPhone) kill() {
	self.t.Helper()
	self.reopen()
	// the fixture takes the identity away for a moment as it starts: what began in it begins again
	self.sidecar.storageBack().stop()
	self.sidecar.resumeStorageBack()
	self.settle("the start's end")
}

func (self *storageBackTestPhone) expectStage(step string, stage StorageBringBackStage, problem string) *StorageBringBackPage {
	self.t.Helper()
	page := self.page()
	if page.Stage != stage || page.Error != problem {
		self.t.Fatalf("%s: the page is at %q with %q, wanted %q with %q", step, page.Stage, page.Error, stage, problem)
	}
	return page
}

// Requires that nothing is picked. The page is at busy, since this phone reaches no storage.
func (self *storageBackTestPhone) expectNothing(step string, problem string) {
	self.t.Helper()
	page := self.expectStage(step, StorageBringBackBusy, problem)
	if len(page.Parts) != 0 || page.SourceKind != "" {
		self.t.Errorf("%s: the page still shows %q with %d parts", step, page.SourceKind, len(page.Parts))
	}
	if record := self.record(); record.Step != storageBackStepNone {
		self.t.Errorf("%s: the record is at %q", step, record.Step)
	}
}

// Requires that the disk has no store of genesisSha256.
func (self *storageBackTestPhone) expectNoStore(step string, genesisSha256 []byte) {
	self.t.Helper()
	root, err := self.disk.OpenStorageRoot(StorageStoreDirectoryName(self.networkId, genesisSha256))
	if err != nil {
		self.t.Fatal(err)
	}
	defer root.Close()
	names, err := storageDirectoryNames(root, ".")
	if err != nil {
		self.t.Fatal(err)
	}
	for _, name := range names {
		if name.Name != storageLockName {
			self.t.Errorf("%s: %s is still on the disk", step, name.Name)
		}
	}
}

// An export of the phone's own island, whose log this device follows.
func (self *storageBackTestPhone) ownExport() *storageRestoreTestLoss {
	self.t.Helper()
	self.own.createRepo("own notes")
	self.ownIsland(self.own)
	// it recorded its log's genesis when it joined, by which it tells its own export from another log's
	if err := self.sidecar.TrustFirstUse(storageJoinTestGenesis(self.own)); err != nil {
		self.t.Fatal(err)
	}
	service := self.component.Service()
	if service == nil {
		self.t.Fatal("the phone's island is not open")
	}
	rows := map[[sha256.Size]byte][]byte{}
	for digest, content := range self.own.source.rows {
		rows[digest] = content
	}
	run, err := verifyConfigAdoptRun(service.ConfigSequencer().settings.Verifier, self.own.signedGenesis, self.own.entries, rows)
	if err != nil {
		self.t.Fatal(err)
	}
	run.descended = true
	if err := service.ConfigSequencer().WriteRun(self.t.Context(), self.networkId, run); err != nil {
		self.t.Fatal(err)
	}
	own := &storageRestoreTestLoss{net: self.own}
	own.export = own.exportOf(self.t, service, self.t.TempDir())
	// the store learned its log with the run, and its follower stands on that log again
	self.ownIsland(self.own)
	return own
}

// A folder that calls opened before it opens its count-th file, and then once.
type storageBackHookFolder struct {
	StorageFolder
	left   atomic.Int64
	opened func()
}

func (self *storageBackHookFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	if self.left.Add(-1) == 0 {
		self.opened()
	}
	return self.StorageFolder.OpenFile(name)
}

// An export of another storage of the network, picked on a device whose storage is its own, another device's or hosted: the
// 12 words are asked for, wrong ones say so, right ones let the device in after the window, and no step touches the store in
// use. A kill at each goes on there, without the folder. Given up, nothing of it stays.
func TestAnExportOfAnotherStorageAsksForItsWords(t *testing.T) {
	nasId := NewId()
	for label, holderId := range map[string]*Id{"its own": nil, "another device's": &nasId, "the network's here": {}} {
		func() {
			defer nameTestCase(t, label)()
			phone := newStorageBackTestPhone(t, holderId)
			inUse := phone.inUse()
			phone.check(phone.loss.folder)
			page := phone.expectStage("checked", StorageBringBackWords, StorageBringBackErrorNone)
			if page.Own || page.SourceKind != StorageBringBackExport || page.MadeAtMs <= 0 || len(page.Parts) != 0 || phone.closedCount.Load() != 1 {
				t.Errorf("the page: %+v, %d folders let go of", page, phone.closedCount.Load())
			}
			phone.kill()
			phone.expectStage("opened again", StorageBringBackWords, StorageBringBackErrorNone)

			wrong := strings.Fields(recoverTestWords(t, 0x41))
			if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActOpen, Words: wrong}); err != nil {
				t.Fatal(err)
			}
			phone.expectStage("another person's words", StorageBringBackWords, StorageBringBackErrorWords)
			if slices.ContainsFunc(wrong, func(word string) bool { return word != "" }) {
				t.Error("the words are still in memory")
			}
			if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActOpen, Words: []string{"no", "words"}}); err != nil {
				t.Fatal(err)
			}
			phone.expectStage("no words", StorageBringBackWords, StorageBringBackErrorWords)

			code := recoverTestCode(t, phone.loss.words)
			if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActOpen, Code: code}); err != nil {
				t.Fatal(err)
			}
			window := DefaultConfigRecoverySettings().Window
			admitted := phone.expectStage("the right words", StorageBringBackLetIn, StorageBringBackErrorNone).AdmitsAtMs
			if admitted < phone.clock.Now().Add(window).UnixMilli() {
				t.Errorf("let in at %d", admitted)
			}
			phone.kill()
			if page := phone.expectStage("opened again in the window", StorageBringBackLetIn, StorageBringBackErrorNone); page.AdmitsAtMs != admitted {
				t.Errorf("after a restart it is let in at %d, before at %d", page.AdmitsAtMs, admitted)
			}

			if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActGiveUp}); err != nil {
				t.Fatal(err)
			}
			phone.expectNothing("given up", StorageBringBackErrorNone)
			phone.expectRestored("given up", "")
			phone.expectNoStore("given up", storageJoinTestGenesis(phone.loss.net))
			if now := phone.inUse(); !storageMoveSameRef(now, inUse) || !bytes.Equal(now.GenesisSha256, inUse.GenesisSha256) {
				t.Errorf("the store in use is %+v, was %+v", now, inUse)
			}
			// the export is as it was, and comes in again
			phone.check(phone.loss.folder)
			phone.expectStage("picked again", StorageBringBackWords, StorageBringBackErrorNone)
		}()
	}
}

// Once the window is over the words are asked for again, and until they are typed nothing has come in.
func TestAfterTheWindowTheWordsAreWantedAgain(t *testing.T) {
	nasId := NewId()
	phone := newStorageBackTestPhone(t, &nasId)
	phone.check(phone.loss.folder)
	filed, err := phone.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, phone.loss.words), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	phone.expectStage("filed", StorageBringBackLetIn, StorageBringBackErrorNone)
	phone.clock.advance(DefaultConfigRecoverySettings().Window + time.Minute)
	restored, _ := phone.component.restoredService()
	if err := restored.logTicks.activate(t.Context(), filed.StatementId); err != nil {
		t.Fatal(err)
	}
	phone.pass()
	phone.expectStage("let in", StorageBringBackWords, StorageBringBackErrorNone)
	if migrations, err := phone.sidecar.StorageMigrations().List(); err != nil || len(migrations) != 0 {
		t.Errorf("something moves before the words: %d, %v", len(migrations), err)
	}
}

// An export of the storage in use is copied beside it on this device, and compared from there: a kill after that needs the
// folder no more. The copy goes as the person lets go of it, and one that a kill left part way goes at the next start.
func TestAnExportOfThisStorageIsComparedFromItsCopy(t *testing.T) {
	phone := newStorageBackTestPhone(t, nil)
	own := phone.ownExport()
	inUse := phone.inUse()
	phone.check(own.folder)
	page := phone.expectStage("checked", StorageBringBackComparing, StorageBringBackErrorNone)
	if !page.Own || page.SourceKind != StorageBringBackExport || page.Progress.Waits != StorageBringWaitsHolder || phone.closedCount.Load() != 1 {
		t.Errorf("the page: %+v, %d folders let go of", page, phone.closedCount.Load())
	}
	record := phone.record()
	if record.Step != storageBackStepCopied || !record.Own {
		t.Fatalf("the record: %+v", record)
	}
	// the folder is gone, and with it every way back to what was picked but the copy
	if err := os.RemoveAll(own.folder.(*storageDirFolder).path); err != nil {
		t.Fatal(err)
	}
	phone.kill()
	phone.expectStage("opened again", StorageBringBackComparing, StorageBringBackErrorNone)
	phone.expectRestored("a copy of this storage", "")

	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActCancel}); err != nil {
		t.Fatal(err)
	}
	phone.expectNothing("cancelled", StorageBringBackErrorNone)
	mark := storageBackCopyMark(record.SourceId)
	phone.expectNoStore("cancelled", mark)
	if now := phone.inUse(); !storageMoveSameRef(now, inUse) {
		t.Errorf("the store in use is %+v, was %+v", now, inUse)
	}

	again := phone.exportAgain()
	phone.check(again.folder)
	record = phone.record()
	phone.setRecord(func(record *storageBackRecord) { record.Step = storageBackStepCopying })
	phone.kill()
	phone.expectNothing("killed as it was copied", StorageBringBackErrorNone)
	phone.expectNoStore("killed as it was copied", storageBackCopyMark(record.SourceId))
}

// One more export of the island, whose log stands already.
func (self *storageBackTestPhone) exportAgain() *storageRestoreTestLoss {
	self.t.Helper()
	own := &storageRestoreTestLoss{net: self.own}
	own.export = own.exportOf(self.t, self.component.Service(), self.t.TempDir())
	return own
}

// A check that a person cancels while it copies lets go of the folder and of what was copied, and one that was killed there
// is at the pick again at the next start.
func TestACheckCutOffLeavesNothing(t *testing.T) {
	phone := newStorageBackTestPhone(t, nil)
	reached, goOn := make(chan struct{}), make(chan struct{})
	folder := &storageBackHookFolder{StorageFolder: phone.loss.folder, opened: func() { close(reached); <-goOn }}
	// the last object of the copy: the list, the manifest and the objects were read once by the check
	files := int64(0)
	if err := phone.loss.folder.ListFiles("", func(name string, byteCount int64) error { files += 1; return nil }); err != nil {
		t.Fatal(err)
	}
	folder.left.Store(files + 2)
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActCheck, Folder: folder, Close: func() { phone.closedCount.Add(1) }}); err != nil {
		t.Fatal(err)
	}
	<-reached
	page := phone.expectStage("while it is read", StorageBringBackChecking, StorageBringBackErrorNone)
	if page.Progress.ByteCount <= 0 || page.Progress.ByteCount < page.Progress.DoneByteCount {
		t.Errorf("the progress: %+v", page.Progress)
	}
	cancelled := make(chan error, 1)
	go func() {
		cancelled <- phone.sidecar.ActOnStorageBringBack(context.Background(), &StorageBringBackAct{Act: StorageBringBackActCancel}, SidecarActConfirmed)
	}()
	awaitTestParked(t, "the cancel", "chan receive", "(*storageBack).stop", cancelled)
	close(goOn)
	if err := <-cancelled; err != nil {
		t.Fatal(err)
	}
	phone.expectNothing("cancelled", StorageBringBackErrorNone)
	phone.expectRestored("cancelled", "")
	phone.expectNoStore("cancelled", storageJoinTestGenesis(phone.loss.net))
	if phone.closedCount.Load() != 1 {
		t.Errorf("%d folders let go of", phone.closedCount.Load())
	}

	phone.check(phone.loss.folder)
	phone.setRecord(func(record *storageBackRecord) { record.Step = storageBackStepCopying })
	phone.kill()
	phone.expectNothing("killed as it was copied", StorageBringBackErrorNone)
	phone.expectRestored("killed as it was copied", "")
	phone.expectNoStore("killed as it was copied", storageJoinTestGenesis(phone.loss.net))
}

// What can't come in says why, leaves nothing on this device, and the folder is let go of: a file that is no export, one that
// is damaged, and another network's.
func TestWhatIsNoExportOfThisNetworkIsRefused(t *testing.T) {
	phone := newStorageBackTestPhone(t, nil)
	empty, other := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "letter.txt"), []byte("dear"), 0o600); err != nil {
		t.Fatal(err)
	}
	theirs := filepath.Join(other, StorageExportDirectoryName(NewId(), NewId()))
	if err := os.MkdirAll(theirs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(theirs, StorageExportManifestName), []byte("signed elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := phone.loss.folder.(*storageDirFolder).path
	damaged := ""
	if err := phone.loss.folder.ListFiles("", func(name string, byteCount int64) error {
		if strings.Contains(name, "/seg/") {
			damaged = filepath.Join(path, filepath.FromSlash(name))
		}
		return nil
	}); err != nil || damaged == "" {
		t.Fatalf("the export has no segment: %v", err)
	}
	content, err := os.ReadFile(damaged)
	if err != nil {
		t.Fatal(err)
	}
	content[len(content)/2] ^= 1
	if err := os.WriteFile(damaged, content, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := int64(0)
	for _, picked := range []struct {
		label   string
		folder  StorageFolder
		problem string
	}{
		{label: "no export", folder: storageBackTestFolder(t, empty), problem: StorageBringBackErrorFiles},
		{label: "another network's", folder: storageBackTestFolder(t, other), problem: StorageBringBackErrorNetwork},
		{label: "damaged", folder: phone.loss.folder, problem: StorageBringBackErrorFiles},
	} {
		phone.check(picked.folder)
		refused += 1
		phone.expectNothing(picked.label, picked.problem)
		phone.expectRestored(picked.label, "")
		phone.expectNoStore(picked.label, storageJoinTestGenesis(phone.loss.net))
		if phone.closedCount.Load() != refused {
			t.Errorf("%s: %d folders let go of, wanted %d", picked.label, phone.closedCount.Load(), refused)
		}
	}
}

// An act that isn't the person's own, or isn't one of the page's stage, does nothing, and lets go of what came with it.
func TestAnActOfAnotherStageDoesNothing(t *testing.T) {
	phone := newStorageBackTestPhone(t, nil)
	closed := 0
	folder := func(act string) *StorageBringBackAct {
		return &StorageBringBackAct{Act: act, Folder: phone.loss.folder, Close: func() { closed += 1 }}
	}
	if err := phone.sidecar.ActOnStorageBringBack(t.Context(), folder(StorageBringBackActCheck), SidecarActMcp); err == nil {
		t.Error("an act that nobody confirmed was taken")
	}
	words := strings.Fields(phone.loss.words)
	for _, act := range []*StorageBringBackAct{
		folder(StorageBringBackActBring), folder(StorageBringBackActChoose), folder("another"),
		{Act: StorageBringBackActOpen, Words: words},
	} {
		if err := phone.act(act); err == nil {
			t.Errorf("%s was taken with nothing picked", act.Act)
		}
	}
	if closed != 4 {
		t.Errorf("%d of 4 folders let go of", closed)
	}
	if slices.ContainsFunc(words, func(word string) bool { return word != "" }) {
		t.Error("refused words are still in memory")
	}
	phone.expectNothing("after them", StorageBringBackErrorNone)

	partId := NewId()
	phone.setRecord(func(record *storageBackRecord) {
		record.Step, record.SourceKind, record.SourceId, record.Own = storageBackStepChoose, StorageBringBackExport, NewId(), true
		record.Parts = []*storageBackPart{
			{StorageBringBackPart: StorageBringBackPart{Key: "chosen", CanChoose: true, Chosen: true, ByteCount: 5}, Way: storageBackWayFiles, SourceId: &partId},
			{StorageBringBackPart: StorageBringBackPart{Key: "erased", CanChoose: true, State: StorageBringBackErased, ByteCount: 7}, Way: storageBackWayFiles, SourceId: &partId, Erased: true},
			{StorageBringBackPart: StorageBringBackPart{Key: "closed"}, SourceId: &partId},
		}
	})
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActChoose, Keys: []string{"erased", "closed"}, On: true}); err == nil {
		t.Error("a part that can't be chosen was")
	}
	if page := phone.expectStage("the choice", StorageBringBackChoose, StorageBringBackErrorNone); page.Parts[1].Chosen || page.NeedByteCount != 5 {
		t.Errorf("a refused choice kept half of it: %+v, %d bytes", page.Parts[1], page.NeedByteCount)
	}
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActChoose, Keys: []string{"erased"}, On: true}); err != nil {
		t.Fatal(err)
	}
	if page := phone.page(); !page.Parts[1].Chosen || page.NeedByteCount != 12 {
		t.Errorf("the person's own tick: %+v, %d bytes", page.Parts[1], page.NeedByteCount)
	}
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActChoose, Keys: []string{"erased", "chosen"}}); err != nil {
		t.Fatal(err)
	}
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActBring}); err == nil {
		t.Error("nothing chosen is brought in")
	}
	phone.setRecord(func(record *storageBackRecord) { record.Step = storageBackStepBringing })
	for _, act := range []*StorageBringBackAct{folder(StorageBringBackActCheck), {Act: StorageBringBackActGiveUp}} {
		if err := phone.act(act); !errors.Is(err, errStorageBackMoving) {
			t.Errorf("%s while it comes in: %v", act.Act, err)
		}
	}
	if closed != 5 {
		t.Errorf("%d of 5 folders let go of", closed)
	}
}

// A takeout is open for as long as the app is. A restart is at the pick again, with a word where it was coming in, and the
// repos it had made stand for the same files picked again.
func TestATakeoutIsPickedAgainAfterARestart(t *testing.T) {
	phone := newStorageBackTestPhone(t, nil)
	directory := t.TempDir()
	writeStorageBackTestFiles(t, directory, storageBackTestTakeout(t, map[string]string{"Files/notes/a.txt": "first"}, nil))
	phone.check(storageBackTestFolder(t, directory))
	page := phone.expectStage("checked", StorageBringBackComparing, StorageBringBackErrorNone)
	if page.SourceKind != StorageBringBackTakeout || phone.closedCount.Load() != 0 || phone.sidecar.storageBack().openTakeout() == nil {
		t.Fatalf("the page: %+v, %d folders let go of", page, phone.closedCount.Load())
	}
	record := phone.record()
	phone.kill()
	phone.expectNothing("opened again while it was compared", StorageBringBackErrorNone)
	if phone.closedCount.Load() != 1 {
		t.Errorf("%d folders let go of at the end of the app", phone.closedCount.Load())
	}

	phone.check(storageBackTestFolder(t, directory))
	if again := phone.record(); again.SourceId != record.SourceId {
		t.Errorf("the same takeout is %s, then %s", record.SourceId, again.SourceId)
	}
	madeId := NewId()
	part := &storageBackPart{StorageBringBackPart: StorageBringBackPart{Key: "Files/notes", Chosen: true}, Way: storageBackWayFiles, Folder: "Files/notes"}
	phone.sidecar.storageBack().stop()
	phone.setRecord(func(record *storageBackRecord) {
		record.setMade(record.madeKey(part), madeId)
		record.Step, record.Parts = storageBackStepBringing, []*storageBackPart{part}
	})
	phone.kill()
	phone.expectNothing("opened again while it came in", StorageBringBackErrorRetry)
	phone.check(storageBackTestFolder(t, directory))
	if again := phone.record(); again.Made[again.madeKey(part)] != madeId {
		t.Errorf("the repo it came into is forgotten: %v", again.Made)
	}
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActCancel}); err != nil {
		t.Fatal(err)
	}
	phone.expectNothing("cancelled", StorageBringBackErrorNone)
}

// What goes on after a start runs beside it, on a busy device only as the app closes again. It then leaves the record alone, so
// the next start still says that the takeout was cut off.
func TestATakeoutCutOffIsToldWhereTheLastStartWasLate(t *testing.T) {
	phone := newStorageBackTestPhone(t, nil)
	directory := t.TempDir()
	writeStorageBackTestFiles(t, directory, storageBackTestTakeout(t, map[string]string{"Files/notes/a.txt": "first"}, nil))
	phone.check(storageBackTestFolder(t, directory))
	phone.sidecar.storageBack().stop()
	phone.setRecord(func(record *storageBackRecord) { record.Step = storageBackStepBringing })
	phone.component.Close()
	phone.sidecar.resumeStorageBack()
	if record := phone.record(); record.Step != storageBackStepBringing {
		t.Errorf("a closed app let go of what was coming in: the record is at %q", record.Step)
	}
	phone.kill()
	phone.expectNothing("opened again", StorageBringBackErrorRetry)
}

// The move of an export's chosen repos: a kill after it was recorded finds it again and records no second one, its end says
// what came and what stayed, the restored store stays until the person has read that and then goes, and the same export can
// be picked again for the rest.
func TestTheEndOfAMoveSaysWhatStayed(t *testing.T) {
	nasId := NewId()
	phone := newStorageBackTestPhone(t, &nasId)
	phone.check(phone.loss.folder)
	state, err := phone.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	genesis := storageJoinTestGenesis(phone.loss.net)
	engine := phone.sidecar.StorageMigrations()
	cameId, stayedId, leftId := NewId(), NewId(), NewId()
	migration, err := engine.Propose(t.Context(), &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationImport, Source: *storageImportedRef(phone.device.sidecarId, state.StoreRestored),
		Destinations: []StorageStoreRef{phone.inUse()}, SourceExportMillis: state.StoreRestored.ExportTimeMs,
		Repos: []*SidecarMigrationRepo{{RepoId: cameId, Admin: true}, {RepoId: stayedId, Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	phone.component.reconcile()
	part := func(repoId Id, chosen bool) *storageBackPart {
		return &storageBackPart{
			StorageBringBackPart: StorageBringBackPart{Key: repoId.String(), Kind: StorageBroughtRepositories, CanChoose: true, Chosen: chosen, ByteCount: 9},
			SourceId:             &repoId, Way: storageBackWayMove,
		}
	}
	phone.setRecord(func(record *storageBackRecord) {
		record.Step = storageBackStepBringing
		record.Parts = []*storageBackPart{part(cameId, true), part(stayedId, true), part(leftId, false)}
	})
	// killed between the migration's record and the page's
	if err := phone.sidecar.moveStorageBack(t.Context(), phone.record()); err != nil {
		t.Fatal(err)
	}
	bring, err := phone.sidecar.storageBringRecord()
	if err != nil {
		t.Fatal(err)
	}
	if record := phone.record(); record.MigrationId == nil || *record.MigrationId != migration.MigrationId || !slices.Contains(bring.Imports, migration.MigrationId) {
		t.Fatalf("the move is not found again: %+v, %v", record.MigrationId, bring.Imports)
	}
	if migrations, err := engine.List(); err != nil || len(migrations) != 1 {
		t.Fatalf("%d moves are recorded, %v", len(migrations), err)
	}
	phone.expectStage("it moves", StorageBringBackBringing, StorageBringBackErrorNone)

	done, err := engine.Get(migration.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	done.State = SidecarMigrationDone
	done.repo(cameId).Step, done.repo(stayedId).Step = SidecarMigrationStepFreed, SidecarMigrationStepSkipped
	if err := engine.save(done); err != nil {
		t.Fatal(err)
	}
	if err := phone.sidecar.updateStorageBringRecord(func(record *storageBringRecord) {
		record.Stays = map[string]string{stayedId.String(): StorageStaysNewReaders}
	}); err != nil {
		t.Fatal(err)
	}
	phone.sidecar.endStorageBackMove(done)
	page := phone.expectStage("the end", StorageBringBackDone, StorageBringBackErrorNone)
	if !page.Parts[0].Done || page.Parts[0].Stayed != "" || page.Parts[1].Done || page.Parts[1].Stayed != StorageStaysNewReaders ||
		page.Parts[2].Done || page.Parts[2].Stayed != "" {
		t.Errorf("the parts: %+v, %+v, %+v", page.Parts[0], page.Parts[1], page.Parts[2])
	}
	beside := func() bool {
		t.Helper()
		state, err := phone.sidecar.storageStateRecord()
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(state.StoresBeside, func(held []byte) bool { return bytes.Equal(held, genesis) })
	}
	if !beside() {
		t.Error("the restored store went before the person read what stayed")
	}
	if err := phone.act(&StorageBringBackAct{Act: StorageBringBackActSeen}); err != nil {
		t.Fatal(err)
	}
	phone.expectNothing("read", StorageBringBackErrorNone)
	phone.expectNoStore("read", genesis)
	if beside() {
		t.Error("the deleted store is still noted")
	}
	if bring, err := phone.sidecar.storageBringRecord(); err != nil || slices.Contains(bring.Imports, migration.MigrationId) {
		t.Errorf("the ended move is still driven: %v, %v", bring, err)
	}
	phone.check(phone.loss.folder)
	phone.expectStage("the same export again", StorageBringBackWords, StorageBringBackErrorNone)
}

// What a move did with a repo is what the page says of its part, and one that is still moving is neither here nor left out.
func TestWhatAMoveLeftOfAPart(t *testing.T) {
	repoId := NewId()
	bring := &storageBringRecord{Stays: map[string]string{repoId.String(): StorageStaysRules}}
	clashId := NewId()
	for step, want := range map[SidecarMigrationStep]StorageBringBackPart{
		SidecarMigrationStepSkipped:  {ByteCount: 4, Stayed: StorageStaysRules, As: "notes (export 20 Nov)"},
		SidecarMigrationStepMerged:   {ByteCount: 4, Done: true, DoneByteCount: 4, As: "notes (export 20 Nov)"},
		SidecarMigrationStepFreed:    {ByteCount: 4, Done: true, DoneByteCount: 4, As: "notes (export 20 Nov)"},
		SidecarMigrationStep("else"): {ByteCount: 4, As: "notes (export 20 Nov)"},
	} {
		part := &storageBackPart{StorageBringBackPart: StorageBringBackPart{ByteCount: 4}, SourceId: &repoId}
		part.fromMigration(&SidecarMigration{
			Repos:   []*SidecarMigrationRepo{{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Step: step}},
			Clashes: []*SidecarMigrationClash{{ClashId: &clashId, RepoId: repoId, Choice: SidecarMigrationKeepBoth, KeepBothName: "notes (export 20 Nov)"}},
		}, bring)
		if part.StorageBringBackPart != want {
			t.Errorf("%s: %+v, wanted %+v", step, part.StorageBringBackPart, want)
		}
	}
}
