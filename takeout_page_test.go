//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// In a browser a copy begins with the person's key alone, over lines that say what is copied and of which network, and each
// asking is another one. No press of theirs takes its place.
func TestTakeoutConfirmAsksInTheSheet(t *testing.T) {
	world, _, saver := newTestHarnessSaver(t, `{"version":1}`)
	for i := range 2 {
		consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{GoesOn: i == 1})
		if err != nil || consent != TakeoutConsentUnlock {
			t.Fatalf("%d: %q %v", i, consent, err)
		}
		lines := testOldVersionsLines(saver.facts[i])
		if saver.asked[i] != HarnessSaveTakeout || !slices.Contains(lines, "act: everything_copied") ||
			!slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "network: ") }) {
			t.Errorf("%d: told %q for %q", i, lines, saver.asked[i])
		}
	}
	if bytes.Equal(saver.seen[0], saver.seen[1]) {
		t.Error("an answer would do for another copy")
	}

	saver.key = nil
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{}); consent != "" || !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("nobody answered: %q %v", consent, err)
	}
	pressed := false
	world.core.SetHarnessSavePress(func(ctx context.Context, step *HarnessSaveStep) error {
		pressed = true
		return nil
	})
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{}); consent != "" || !errors.Is(err, ErrSidecarActPresence) || pressed {
		t.Errorf("with a press alone: %q %v, asked for one: %t", consent, err, pressed)
	}
}

// An app has asked for its device's unlock itself, so nothing here says yes for it.
func TestTakeoutConfirmIsABrowsers(t *testing.T) {
	world, _, _ := newTestHarnessSaver(t, `{"version":1}`)
	world.core.SetHarnessSavePresence(nil)
	if consent, err := world.core.ConfirmTakeout(t.Context(), &TakeoutConfirmArgs{}); consent != "" || !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("an app: %q %v", consent, err)
	}
}

// A place whose writer waits at its Commit until somebody saved the file, as a browser's page does.
type testTakeoutPageFolder struct {
	StorageFolder
	// one for each file that waits, and one for each that is saved
	waits chan string
	saved chan struct{}
	// closed at the cancel
	cancelled  chan struct{}
	cancelOnce sync.Once
	ended      atomic.Int32
}

func newTestTakeoutPageFolder(t *testing.T, takeout *Takeout, dir string) (*testTakeoutPageFolder, *TakeoutPlace) {
	t.Helper()
	place := testTakeoutPlace(t, takeout, dir)
	folder := &testTakeoutPageFolder{StorageFolder: place.Folder, waits: make(chan string, 100), saved: make(chan struct{}, 100), cancelled: make(chan struct{})}
	place.Folder = folder
	return folder, place
}

func (self *testTakeoutPageFolder) CreateFile(name string) (StorageFolderWriter, error) {
	writer, err := self.StorageFolder.CreateFile(name)
	if err != nil {
		return nil, err
	}
	return &testTakeoutPageWriter{StorageFolderWriter: writer, folder: self, name: name}, nil
}

// The place is a folder of files, and going on in one takes away what a cut write left.
func (self *testTakeoutPageFolder) RemoveFile(name string) error {
	return self.StorageFolder.(StorageFolderRemover).RemoveFile(name)
}

func (self *testTakeoutPageFolder) CancelCopy() {
	self.cancelOnce.Do(func() { close(self.cancelled) })
}

func (self *testTakeoutPageFolder) EndCopy() {
	self.CancelCopy()
	self.ended.Add(1)
}

// The name of the next file that waits.
func (self *testTakeoutPageFolder) next(t *testing.T) string {
	t.Helper()
	select {
	case name := <-self.waits:
		return name
	case <-time.After(sidecarTestTimeout):
		t.Fatal("no file waits")
		return ""
	}
}

type testTakeoutPageWriter struct {
	StorageFolderWriter
	folder *testTakeoutPageFolder
	name   string
}

func (self *testTakeoutPageWriter) Commit() error {
	self.folder.waits <- self.name
	select {
	case <-self.folder.saved:
		return self.StorageFolderWriter.Commit()
	case <-self.folder.cancelled:
		self.StorageFolderWriter.Abort()
		return context.Canceled
	}
}

// A cancel and a lock end the wait of a file that a page has yet to save, and the folder hears of the end before the copy
// counts as ended. The copy goes on in another folder of the same place.
func TestTakeoutEndsTheWaitForAPage(t *testing.T) {
	world := newTestTakeoutWorld(t, newTestTakeoutSection(TakeoutPartFiles, map[string]string{"Home/a.txt": "a"}))
	takeout := world.takeout()
	dir := t.TempDir()
	folder, place := newTestTakeoutPageFolder(t, takeout, dir)
	if err := takeout.Begin(t.Context(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	folder.next(t)
	folder.saved <- struct{}{}
	folder.next(t)
	takeout.Cancel()
	if err := takeout.Wait(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled copy ended with %v", err)
	}
	if ended := folder.ended.Load(); ended != 1 {
		t.Errorf("the folder heard of %d ends", ended)
	}
	if standing := testTakeoutStanding(t, takeout); standing.State != TakeoutStopped || standing.Problem != TakeoutProblemNone {
		t.Errorf("it stands at %+v", standing)
	}

	folder, place = newTestTakeoutPageFolder(t, takeout, dir)
	if err := takeout.GoOn(t.Context(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	folder.next(t)
	locked := make(chan struct{})
	go func() {
		defer close(locked)
		takeout.locked()
	}()
	select {
	case <-locked:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("a lock waits for the page")
	}
	if ended := folder.ended.Load(); ended != 1 {
		t.Errorf("at the lock the folder heard of %d ends", ended)
	}

	folder, place = newTestTakeoutPageFolder(t, takeout, dir)
	for range cap(folder.saved) {
		folder.saved <- struct{}{}
	}
	if err := takeout.GoOn(t.Context(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	if err := takeout.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if standing := testTakeoutStanding(t, takeout); standing.State != TakeoutDone || folder.ended.Load() != 1 {
		t.Errorf("it stands at %+v after %d ends", standing, folder.ended.Load())
	}
}

// The component that closes a network's store, with the network's copy.
type testTakeoutStoreComponent struct {
	*testStoreComponent
	takeout *Takeout
}

func (self *testTakeoutStoreComponent) Locked() {
	self.takeout.locked()
	self.testStoreComponent.Locked()
}

// A person signs out while a file waits for the page: the sign-out ends the copy, and doesn't wait for a press.
func TestASignOutEndsACopyThatWaitsForAPage(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageOwn})
	world.installAuthority(t, nil)
	takeout := newTakeout(world.sidecar)
	section := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"Home/a.txt": "a"})
	takeout.sections = func(context.Context, bool) ([]takeoutSection, error) { return []takeoutSection{section}, nil }
	memberId := NewId()
	takeout.member = func() (Id, bool) { return memberId, true }
	component := &testTakeoutStoreComponent{
		testStoreComponent: &testStoreComponent{testComponent: newTestComponent("takeout-store"), platform: world.platform, called: NewMonitorValue(0)},
		takeout:            takeout,
	}
	if _, err := world.sidecar.AddComponent(component); err != nil {
		t.Fatal(err)
	}
	folder, place := newTestTakeoutPageFolder(t, takeout, t.TempDir())
	if err := takeout.Begin(t.Context(), &TakeoutArgs{Place: place, Consent: TakeoutConsentUnlock}); err != nil {
		t.Fatal(err)
	}
	folder.next(t)
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	if err := world.sidecar.LogoutWith(ctx, testLogoutDeletes); err != nil {
		t.Fatalf("a sign-out while a file waits: %v", err)
	}
	if ended := folder.ended.Load(); ended != 1 {
		t.Errorf("the folder heard of %d ends", ended)
	}
	world.assertOwn(t, false)
}
