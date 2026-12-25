//go:build darwin || linux

// Text typed in ur's own editor outlives the daemon that kept its drafts (DESIGN-COMPUTE 39.16).
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// A daemon that knows only the editors it opened itself, as one that restarted does.
type testUrFileDaemon struct {
	stateLock sync.Mutex
	session   string
	version   string
	opens     int
	left      []string
	// What files.status answers about the session, whatever it is. Nil asks the daemon's own state.
	status func() (*sidecar.FileEditorAnswer, error)
	// Each draft the daemon took.
	drafts chan string
}

// Answers one call of the terminal's.
func (self *testUrFileDaemon) call(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch method {
	case "files.open":
		self.opens += 1
		self.session = fmt.Sprintf("editor-%d", self.opens)
		return &sidecar.FileEditorAnswer{Editor: &sidecar.FileEditorResult{SessionId: self.session, Path: args.Path, Version: self.version, State: "opened"}}, nil
	case "files.leave":
		self.left = append(self.left, args.SessionId)
		return &sidecar.FileEditorAnswer{}, nil
	case "files.status":
		if self.status != nil {
			return self.status()
		}
	}
	if args.SessionId != self.session {
		return nil, errors.New("the daemon has no such editor")
	}
	if method == "files.draft" {
		self.drafts <- args.Text
	}
	return &sidecar.FileEditorAnswer{Editor: &sidecar.FileEditorResult{SessionId: args.SessionId, State: "draft"}}, nil
}

// An editor opened before the daemon restarted, on a terminal of its own.
func testUrFileRestarted(t *testing.T, daemon *testUrFileDaemon) (*urFileEditor, *os.File) {
	t.Helper()
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 100, Rows: 8}); err != nil {
		t.Fatal(err)
	}
	// the keys arrive before the editor turns the line discipline off
	state, err := term.MakeRaw(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { term.Restore(int(slave.Fd()), state) })
	go io.Copy(io.Discard, master)
	daemon.drafts = make(chan string, 64)
	return &urFileEditor{tty: &osTty{file: slave, reader: bufio.NewReader(slave)}, call: daemon.call, selection: sidecar.FileOpenArgs{Path: "notes.md"},
		opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened", EditByteCount: 1024}}, master
}

// While the person types, the editor finds the restarted daemon's session by itself and the draft goes on there.
func TestUrOpenEditGoesOnAfterTheDaemonRestarts(t *testing.T) {
	daemon := &testUrFileDaemon{version: "one"}
	editor, master := testUrFileRestarted(t, daemon)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- editor.builtin(ctx, "", "") }()
	if _, err := master.WriteString("kept"); err != nil {
		t.Fatal(err)
	}
	select {
	case text := <-daemon.drafts:
		if text != "kept" {
			t.Errorf("the draft holds %q", text)
		}
	case err := <-ended:
		t.Fatalf("the editor ended: %v", err)
	}
	if _, err := master.WriteString("\x1b"); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if editor.opened.SessionId != "editor-1" || daemon.opens != 1 || len(daemon.left) != 0 {
		t.Errorf("the edit went on in %q after %d opens, %q left", editor.opened.SessionId, daemon.opens, daemon.left)
	}
}

// Where the file moved on meanwhile, going on would take that change back. The text is in a private file then, which
// the editor names as it closes.
func TestUrOpenTextNoDaemonTakesIsInAFile(t *testing.T) {
	folder := t.TempDir()
	t.Setenv("TMPDIR", folder)
	daemon := &testUrFileDaemon{version: "two"}
	editor, master := testUrFileRestarted(t, daemon)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	if _, err := master.WriteString("mine\x1b"); err != nil {
		t.Fatal(err)
	}
	err := editor.builtin(ctx, "", "")
	if err == nil {
		t.Fatal("the editor closed as if the draft were kept")
	}
	files, globErr := filepath.Glob(filepath.Join(folder, "*", "notes.md"))
	if globErr != nil || len(files) != 1 {
		t.Fatalf("the text is in %q, %v, after %v", files, globErr, err)
	}
	holds, readErr := os.ReadFile(files[0])
	if readErr != nil || string(holds) != "mine" || !strings.Contains(err.Error(), "Recover it from "+files[0]) {
		t.Errorf("%s holds %q, %v, and the editor says %q", files[0], holds, readErr, err)
	}
	for _, private := range []string{files[0], filepath.Dir(files[0])} {
		if info, err := os.Stat(private); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is open to others: %v, %v", private, info, err)
		}
	}
	if len(daemon.drafts) != 0 || editor.opened.SessionId != "before" || len(daemon.left) == 0 {
		t.Errorf("%d drafts, the edit is in %q, %q left", len(daemon.drafts), editor.opened.SessionId, daemon.left)
	}
}

// A draft refused by a daemon that still has the editor, or still works on the last one, opens the file no second time.
func TestUrOpenReattachesOnlyToANewDaemon(t *testing.T) {
	for _, busy := range []bool{false, true} {
		daemon := &testUrFileDaemon{version: "one", status: func() (*sidecar.FileEditorAnswer, error) {
			if busy {
				return nil, errors.New("rpc: " + sidecar.ErrFileEditorBusy.Error())
			}
			return &sidecar.FileEditorAnswer{Editor: &sidecar.FileEditorResult{SessionId: "before", State: "draft"}}, nil
		}}
		editor := &urFileEditor{call: daemon.call, opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one"}}
		if err := editor.keep(t.Context(), "mine"); err == nil || daemon.opens != 0 {
			t.Errorf("busy %v: %v after %d opens", busy, err, daemon.opens)
		}
	}
}
