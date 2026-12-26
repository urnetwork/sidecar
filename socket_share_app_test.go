//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// File links in an app that is its own core (socket_share_app.go), on the share tests' network, store and clock: the
// share has a copy from Add to its end, while the file the person picked is never touched, whatever becomes of the
// share; a restart serves the same link from a folder that moved, a link of another network is never dialed, and with no
// share nothing arms the clock.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type testFileShares struct {
	*testShareFixture
	own   string
	files *SidecarFileShares
}

func newTestFileShares(t *testing.T) *testFileShares {
	t.Helper()
	fixture := &testFileShares{testShareFixture: newTestShareFixture(t)}
	fixture.own = filepath.Join(fixture.directory, "own")
	fixture.open()
	return fixture
}

// The app's process, begun over the same store, network and folder.
func (self *testFileShares) open() {
	ctx, cancel := context.WithCancel(context.Background())
	self.t.Cleanup(cancel)
	self.files = newSidecarFileShares(ctx, testNetworkId, self.backend, self.own, self.clock, NewNoopLogger())
	self.files.shares.dialerSidecarId = self.net.dialerSidecarId
	self.shares = self.files.shares
}

// The file that was picked is as it was: nothing of a share moves, changes or deletes it.
func (self *testFileShares) checkPicked(picked string, when string) {
	self.t.Helper()
	if content, err := os.ReadFile(picked); err != nil || !bytes.Equal(content, testShareContent) {
		self.t.Errorf("the picked file is not as it was %s: %v", when, err)
	}
}

func (self *testFileShares) add(name string, uses uint32) (*SidecarFileShare, string) {
	self.t.Helper()
	picked := self.file("picked-"+name, testShareContent)
	share, err := self.files.Add(context.Background(), &SidecarFileShareArgs{Path: picked, Name: name, Uses: uses, Expires: time.Hour})
	if err != nil {
		self.t.Fatal(err)
	}
	return share, picked
}

func testPathGone(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// Waits for path to go, which the end of a share does on its own goroutine.
func testAwaitPathGone(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !testPathGone(path); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s stays", filepath.Base(path))
		}
	}
}

func TestFileShareHasItsCopyUntilItEnds(t *testing.T) {
	fixture := newTestFileShares(t)
	share, picked := fixture.add("Report 2026.pdf", 1)
	kept := filepath.Join(fixture.own, share.Token, "Report 2026.pdf")
	if testPathGone(kept) {
		t.Fatal("the share has no copy")
	}
	fixture.checkPicked(picked, "once it is shared")
	statuses, _, err := fixture.files.List()
	if err != nil || len(statuses) != 1 || filepath.Base(statuses[0].Path) != "Report 2026.pdf" || statuses[0].RemainingCount != 1 || !statuses[0].Serving {
		t.Fatalf("the list: %+v, %v", statuses, err)
	}
	_, secret, _ := strings.Cut(share.Link, "#")
	for _, printed := range []string{fmt.Sprint(*share), fmt.Sprintf("%#v", *share), fmt.Sprintf("%+v", statuses[0])} {
		if strings.Contains(printed, secret) {
			t.Error("a share prints its link")
		}
	}

	link, err := ParseShareLink(share.Link)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(fixture.directory, "got.pdf")
	var last, size int64
	if err := fixture.files.Get(context.Background(), link, out, func(byteCount int64, of int64) { last, size = byteCount, of }); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, testShareContent) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
	if want := int64(len(testShareContent)); last != want || size != want {
		t.Errorf("progress ended at %d of %d", last, size)
	}
	// its only use is done, which ends it and deletes the file
	testAwaitPathGone(t, filepath.Join(fixture.own, share.Token))
	fixture.checkPicked(picked, "after the last use")
}

func TestFileShareRemoveDeletesItsCopy(t *testing.T) {
	fixture := newTestFileShares(t)
	share, picked := fixture.add("notes.txt", 0)
	if err := fixture.files.Remove(share.Token); err != nil {
		t.Fatal(err)
	}
	if !testPathGone(filepath.Join(fixture.own, share.Token)) || fixture.record(share.Token) != nil || fixture.net.listening(socketShareNamePrefix+share.Token) {
		t.Error("something of a removed share stays")
	}
	if err := fixture.files.Remove(share.Token); !errors.Is(err, ErrShareNone) {
		t.Errorf("a second remove: %v", err)
	}
	fixture.checkPicked(picked, "after the link was ended")
}

func TestFileShareExpiryDeletesItsCopy(t *testing.T) {
	fixture := newTestFileShares(t)
	share, picked := fixture.add("notes.txt", 0)
	fixture.clock.advance(time.Hour)
	testAwaitPathGone(t, filepath.Join(fixture.own, share.Token))
	fixture.checkPicked(picked, "after the expiry")
}

// The app is closed and opened again, its folder at another path, as an iPhone's is after an update. A copy that no
// record names goes: what was being copied as the app was killed is one.
func TestFileShareServesAgainFromAFolderThatMoved(t *testing.T) {
	fixture := newTestFileShares(t)
	share, _ := fixture.add("photo.jpg", 2)
	leftToken := encodeShareToken(make([]byte, socketShareGetIdByteCount))
	if err := os.MkdirAll(filepath.Join(fixture.own, leftToken), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.own, leftToken, "left.bin"), testShareContent, 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.shares.stop()
	moved := fixture.own + "-moved"
	if err := os.Rename(fixture.own, moved); err != nil {
		t.Fatal(err)
	}
	fixture.own = moved
	fixture.open()
	if !fixture.shares.load() {
		t.Fatal("the records don't read")
	}
	if !testPathGone(filepath.Join(moved, leftToken)) {
		t.Error("a copy with no record stays")
	}
	link, err := ParseShareLink(share.Link)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.files.Get(context.Background(), link, filepath.Join(fixture.directory, "again.jpg"), nil); err != nil {
		t.Fatalf("the link after the app opened again: %v", err)
	}
}

// Whatever ends an add before its link is there, the picked file stays as it was and no copy stays.
func TestFileShareFailedAddLeavesThePickedFile(t *testing.T) {
	fixture := newTestFileShares(t)
	picked := fixture.file("picked", testShareContent)
	func() {
		fixture.backend.stateLock.Lock()
		defer fixture.backend.stateLock.Unlock()
		fixture.backend.listenErr = &SocketCodeError{Err: ErrSocketUnavailable}
	}()
	if _, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: picked, Name: "a.txt", Uses: 1}); !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("an add with no sockets: %v", err)
	}
	fixture.checkPicked(picked, "after an add with no sockets")
	if _, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: picked, Uses: 1, Expires: 31 * 24 * time.Hour}); !errors.Is(err, ErrShareExpiresTooLong) {
		t.Errorf("31 days: %v", err)
	}
	fixture.checkPicked(picked, "after an add for 31 days")
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.files.Add(ended, &SidecarFileShareArgs{Path: picked, Uses: 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("an add that was given up: %v", err)
	}
	fixture.checkPicked(picked, "after an add that was given up")
	if entries, _ := os.ReadDir(fixture.own); len(entries) != 0 {
		t.Errorf("%d copies stay in the shares' folder", len(entries))
	}
	if _, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: fixture.directory, Uses: 1}); !errors.Is(err, ErrShareNotFile) {
		t.Errorf("a folder: %v", err)
	}
}

// A named pipe is refused at once, by an app's add and by the hash of `ur share add`: an open of one waits for its other
// end, and nobody has it.
func TestFileShareRefusesAPipe(t *testing.T) {
	fixture := newTestFileShares(t)
	pipe := filepath.Join(fixture.directory, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(fixture.directory, "link")
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pipe, link} {
		for what, call := range map[string]func() error{
			"add": func() error {
				_, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: path, Uses: 1})
				return err
			},
			"hash": func() error {
				_, _, _, err := HashShareFile(context.Background(), path, 1<<10)
				return err
			},
		} {
			refused := make(chan error, 1)
			go func() { refused <- call() }()
			select {
			case err := <-refused:
				if !errors.Is(err, ErrShareNotFile) {
					t.Errorf("%s of %s: %v", what, filepath.Base(path), err)
				}
			case <-time.After(30 * time.Second):
				t.Errorf("%s of %s waits for the pipe's other end", what, filepath.Base(path))
				// both ends at once let it go, so that the fixture can close
				if file, err := os.OpenFile(pipe, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
					<-refused
					file.Close()
				}
			}
		}
	}
	if entries, _ := os.ReadDir(fixture.own); len(entries) != 0 {
		t.Errorf("%d copies of a pipe", len(entries))
	}
}

// The app is killed as it copies: its share has half a copy and no record. The next run deletes that half, and the
// person's own file stays.
func TestFileShareKilledInTheCopyLeavesThePickedFile(t *testing.T) {
	fixture := newTestFileShares(t)
	picked := fixture.file("picked", testShareContent)
	token, secret := NewShareCredentials()
	clear(secret)
	half, _, _, err := fixture.shares.copyOwnFile(context.Background(), token, picked, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(half, int64(len(testShareContent)/2)); err != nil {
		t.Fatal(err)
	}
	fixture.shares.stop()
	fixture.open()
	if !fixture.shares.load() {
		t.Fatal("the records don't read")
	}
	if !testPathGone(filepath.Dir(half)) {
		t.Error("half a copy stays")
	}
	fixture.checkPicked(picked, "after the kill")
}

// A sign-out in the middle of a copy: Close ends it and waits, so that what is erased next stays erased.
func TestFileShareCloseEndsACopyThatIsMade(t *testing.T) {
	fixture := newTestFileShares(t)
	picked := fixture.file("picked", testShareContent)
	fixture.files.Close()
	if err := os.RemoveAll(fixture.own); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: picked, Uses: 1}); !errors.Is(err, ErrSocketUnavailable) {
		t.Errorf("an add after the close: %v", err)
	}
	if !testPathGone(fixture.own) {
		t.Error("an add after the close made the folder again")
	}
	fixture.checkPicked(picked, "after the close")

	fixture.open()
	entered, leave := make(chan struct{}), make(chan struct{})
	fixture.files.shares.copying = func() {
		close(entered)
		<-leave
	}
	added := make(chan error, 1)
	go func() {
		_, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: picked, Uses: 1})
		added <- err
	}()
	testSocketAwait(t, entered, "the copy to begin")
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		fixture.files.Close()
	}()
	select {
	case <-closed:
		t.Error("the close did not wait for the copy")
	case <-time.After(50 * time.Millisecond):
	}
	close(leave)
	testSocketAwait(t, closed, "the close")
	if err := <-added; !errors.Is(err, context.Canceled) {
		t.Errorf("the add that was cut off: %v", err)
	}
	if entries, _ := os.ReadDir(fixture.own); len(entries) != 0 {
		t.Errorf("%d copies stay after the close", len(entries))
	}
	fixture.checkPicked(picked, "after a copy that was cut off")
}

// §6.4: a link reaches the sharer's own network alone, so another's is refused here and dials nobody.
func TestFileShareGetRefusesAnotherNetwork(t *testing.T) {
	fixture := newTestFileShares(t)
	share, _ := fixture.add("notes.txt", 0)
	link, err := ParseShareLink("bcdefghijk" + strings.TrimPrefix(share.Link, "abcdefghij"))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(fixture.directory, "other")
	if err := fixture.files.Get(context.Background(), link, out, nil); !errors.Is(err, ErrShareOtherNetwork) {
		t.Fatalf("another network's link: %v", err)
	}
	if dialed := fixture.backend.dialedNames(); len(dialed) != 0 || !testPathGone(out+".part") {
		t.Errorf("it dialed %+v, or left a part", dialed)
	}
}

// Nothing wakes a phone that shares nothing: run waits for an add, and looks every ResumeInterval while there is one.
func TestFileSharesWaitWithNoShare(t *testing.T) {
	fixture := newTestFileShares(t)
	interval := fixture.shares.settings.ResumeInterval
	fixture.clock.flushArmed()
	go fixture.shares.run()
	select {
	case wait := <-fixture.clock.armed:
		t.Fatalf("no share yet, and a wait of %s", wait)
	case <-time.After(100 * time.Millisecond):
	}
	share, _ := fixture.add("notes.txt", 0)
	fixture.clock.awaitArmed(t, interval)
	if err := fixture.files.Remove(share.Token); err != nil {
		t.Fatal(err)
	}
	fixture.clock.flushArmed()
	fixture.clock.advance(interval)
	select {
	case wait := <-fixture.clock.armed:
		t.Errorf("no share any more, and a wait of %s", wait)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestShareFileName(t *testing.T) {
	for name, want := range map[string]string{
		"a.txt": "a.txt", "../../etc/passwd": "passwd", `C:\x\b.doc`: "b.doc", "": "file", "..": "file", "a\nb\x00.txt": "ab.txt", " x ": "x",
		strings.Repeat("é", 150) + ".jpeg": strings.Repeat("é", 97) + ".jpeg",
	} {
		if got := shareFileName(name); got != want {
			t.Errorf("%q is %q, not %q", name, got, want)
		}
	}
}
