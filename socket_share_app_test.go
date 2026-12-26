//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// File links in an app that is its own core (socket_share_app.go), on the share tests' network, store and clock: the
// file belongs to its share from Add to its end, a restart serves the same link from a folder that moved, a failed Add
// gives the file back, a link of another network is never dialed, and with no share nothing arms the clock.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

func TestFileShareOwnsItsFileUntilItEnds(t *testing.T) {
	fixture := newTestFileShares(t)
	share, picked := fixture.add("Report 2026.pdf", 1)
	kept := filepath.Join(fixture.own, share.Token, "Report 2026.pdf")
	if !testPathGone(picked) || testPathGone(kept) {
		t.Fatal("the picked file is not the share's own")
	}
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
}

func TestFileShareRemoveDeletesItsFile(t *testing.T) {
	fixture := newTestFileShares(t)
	share, _ := fixture.add("notes.txt", 0)
	if err := fixture.files.Remove(share.Token); err != nil {
		t.Fatal(err)
	}
	if !testPathGone(filepath.Join(fixture.own, share.Token)) || fixture.record(share.Token) != nil || fixture.net.listening(socketShareNamePrefix+share.Token) {
		t.Error("something of a removed share stays")
	}
	if err := fixture.files.Remove(share.Token); !errors.Is(err, ErrShareNone) {
		t.Errorf("a second remove: %v", err)
	}
}

func TestFileShareExpiryDeletesItsFile(t *testing.T) {
	fixture := newTestFileShares(t)
	share, _ := fixture.add("notes.txt", 0)
	fixture.clock.advance(time.Hour)
	testAwaitPathGone(t, filepath.Join(fixture.own, share.Token))
}

// The app is closed and opened again, its folder at another path, as an iPhone's is after an update. A file that no
// record names goes: what was being shared as the app was killed is one.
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
		t.Error("a file with no record stays")
	}
	link, err := ParseShareLink(share.Link)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.files.Get(context.Background(), link, filepath.Join(fixture.directory, "again.jpg"), nil); err != nil {
		t.Fatalf("the link after the app opened again: %v", err)
	}
}

func TestFileShareFailedAddGivesTheFileBack(t *testing.T) {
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
	if _, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: picked, Uses: 1, Expires: 31 * 24 * time.Hour}); !errors.Is(err, ErrShareExpiresTooLong) {
		t.Errorf("31 days: %v", err)
	}
	if content, err := os.ReadFile(picked); err != nil || !bytes.Equal(content, testShareContent) {
		t.Errorf("the file did not come back: %v", err)
	}
	if entries, _ := os.ReadDir(fixture.own); len(entries) != 0 {
		t.Errorf("%d files stay in the shares' folder", len(entries))
	}
	if _, err := fixture.files.Add(context.Background(), &SidecarFileShareArgs{Path: fixture.directory, Uses: 1}); !errors.Is(err, ErrShareNotFile) {
		t.Errorf("a folder: %v", err)
	}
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
