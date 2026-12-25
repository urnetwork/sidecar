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
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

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
	// The draft files.open finds, "" for none.
	draft string
	// Why files.open shows the file and edits it not, "" where it can be edited.
	readOnly string
	// What files.status answers about the session, whatever it is. Nil asks the daemon's own state.
	status func() (*sidecar.FileEditorAnswer, error)
	// Each draft the daemon took.
	drafts chan string
	saves  []string
}

// Answers one call of the terminal's.
func (self *testUrFileDaemon) call(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch method {
	case "files.open":
		self.opens += 1
		self.session = fmt.Sprintf("editor-%d", self.opens)
		opened := &sidecar.FileEditorResult{SessionId: self.session, Path: args.Path, Version: self.version, State: "opened", ReadOnly: self.readOnly}
		if self.draft != "" {
			opened.State, opened.DraftId, opened.Text = "draft", "draft-id", self.draft
		}
		return &sidecar.FileEditorAnswer{Editor: opened}, nil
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
	switch method {
	case "files.draft":
		self.drafts <- args.Text
	case "files.save":
		self.saves = append(self.saves, args.Text)
		return &sidecar.FileEditorAnswer{Editor: &sidecar.FileEditorResult{SessionId: args.SessionId, Path: "notes.md", State: "saved"}}, nil
	case "files.export":
		return &sidecar.FileEditorAnswer{Export: &sidecar.FileExportData{Ticket: "ticket", Content: []byte("a copy")}}, nil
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
	if editor.opened.SessionId != "editor-1" || daemon.opens != 1 || !slices.Equal(daemon.left, []string{"before"}) {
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

// The file's draft may be another's by then: one the person began in a second window or on another device, or went on
// with there. The edit goes on only over a draft of its own, one whose answer never came among them.
func TestUrOpenGoesOnFromNoDraftOfAnotherEditor(t *testing.T) {
	for _, c := range []struct {
		draft string
		kept  bool
	}{{draft: "acknowledged", kept: true}, {draft: "unanswered", kept: true}, {draft: "as it opened", kept: true}, {draft: "earlier"}, {draft: "another's"}} {
		daemon := &testUrFileDaemon{session: "before", version: "one", drafts: make(chan string, 64)}
		editor := &urFileEditor{call: daemon.call, selection: sidecar.FileOpenArgs{Path: "notes.md"},
			opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened", Text: "as it opened"}}
		for _, text := range []string{"earlier", "acknowledged"} {
			if err := editor.keep(t.Context(), text); err != nil {
				t.Fatal(err)
			}
		}
		editor.given.add("unanswered")
		for 0 < len(daemon.drafts) {
			<-daemon.drafts
		}
		// the daemon restarts, and the file opens with this draft
		daemon.session, daemon.draft = "", c.draft
		err := editor.keep(t.Context(), "mine")
		if (err == nil) != c.kept || (len(daemon.drafts) == 1) != c.kept {
			t.Errorf("over %q: %v, %d drafts written", c.draft, err, len(daemon.drafts))
		}
		// the editor that goes on is the one that stays, so no other holds agents off the file
		if left := map[bool]string{true: "before", false: "editor-1"}[c.kept]; !slices.Equal(daemon.left, []string{left}) {
			t.Errorf("over %q: %q left, want %q", c.draft, daemon.left, left)
		}
	}
}

// Every opening is told in the file's record, so a file that moved on is opened once more and not every few seconds for
// as long as the person types. The editor says meanwhile that no draft holds the text.
func TestUrOpenOpensAFileThatMovedOnOnce(t *testing.T) {
	daemon := &testUrFileDaemon{version: "two"}
	editor := &urFileEditor{call: daemon.call, selection: sidecar.FileOpenArgs{Path: "notes.md"},
		opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened"}}
	view := &urFileView{text: []rune("mine"), edited: true}
	if status := editor.status(view); strings.Contains(status, "no draft") {
		t.Errorf("the editor says %q before a draft was refused", status)
	}
	for range 3 {
		if err := editor.keep(t.Context(), "mine"); err == nil {
			t.Fatal("a draft was written over the later version")
		}
	}
	if daemon.opens != 1 || len(daemon.left) != 1 {
		t.Errorf("the file was opened %d times, %q left", daemon.opens, daemon.left)
	}
	if status := editor.status(view); !strings.Contains(status, "unsaved, no draft") {
		t.Errorf("the editor says %q", status)
	}
}

// Ctrl-S after the daemon restarted, with nothing typed since the last draft, saves the text and doesn't end the editor
// with a refusal. A choice goes to no new daemon: that one told of no conflict, and the draft holds what it was for.
func TestUrOpenSavesAfterTheDaemonRestarts(t *testing.T) {
	for choice, saved := range map[string]bool{"": true, "mine": false, "theirs": false, "copy": false, "resolve": false} {
		daemon := &testUrFileDaemon{version: "one", draft: "mine"}
		editor := &urFileEditor{call: daemon.call, console: true, selection: sidecar.FileOpenArgs{Path: "notes.md"},
			opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened"}}
		editor.given.took("mine")
		err := editor.save(t.Context(), "mine", choice)
		if (err == nil) != saved || (len(daemon.saves) == 1) != saved || (daemon.opens == 1) != saved {
			t.Errorf("choice %q: %v, saved %q after %d opens", choice, err, daemon.saves, daemon.opens)
		}
	}
	// a version another wrote meanwhile is never saved over
	daemon := &testUrFileDaemon{version: "two"}
	editor := &urFileEditor{call: daemon.call, console: true, selection: sidecar.FileOpenArgs{Path: "notes.md"},
		opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened"}}
	if err := editor.save(t.Context(), "mine", ""); err == nil || len(daemon.saves) != 0 {
		t.Errorf("over a later version: %v, saved %q", err, daemon.saves)
	}
}

// The daemon can restart while the person types the copy's name. The file is opened again then, one that is only shown or
// has a card alone too, and the copy is made where nothing about the file changed.
func TestUrOpenExportsAfterTheDaemonRestarts(t *testing.T) {
	for _, c := range []struct {
		opened, now string
		handOver    bool
		exported    bool
	}{{exported: true}, {opened: "Can't be edited here yet", now: "Can't be edited here yet", handOver: true, exported: true}, {now: "Read only: past 4 MiB"}} {
		t.Chdir(t.TempDir())
		daemon := &testUrFileDaemon{version: "one", readOnly: c.now}
		editor := &urFileEditor{call: daemon.call, tty: &testUrDisplacedTty{}, selection: sidecar.FileOpenArgs{Path: "notes.md", HandOver: c.handOver},
			opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened", ReadOnly: c.opened}}
		name, err := editor.export(t.Context())
		if holds, _ := os.ReadFile("notes.md"); (err == nil) != c.exported || (name != "") != c.exported || (string(holds) == "a copy") != c.exported {
			t.Errorf("%+v: %q, %v, the copy holds %q", c, name, err, holds)
		}
	}
}

// An editor nobody typed in follows the file on after the daemon restarted, so that typing begins on the version there is.
// Where the file opens with a draft, as one begun on another device, the editor stays as it is, and it opens the file
// again a minute later and not with every look, since each opening is told in the file's record.
func TestUrOpenFollowsTheFileAfterTheDaemonRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		restarted := func(daemon *testUrFileDaemon) (*urFileEditor, *urFileView) {
			return &urFileEditor{call: daemon.call, selection: sidecar.FileOpenArgs{Path: "notes.md"},
				opened: &sidecar.FileEditorResult{SessionId: "before", Path: "notes.md", Version: "one", State: "opened", Text: "first"}}, &urFileView{text: []rune("first")}
		}
		daemon := &testUrFileDaemon{version: "two"}
		editor, view := restarted(daemon)
		editor.refresh(t.Context(), view)
		if editor.opened.SessionId != "editor-1" || editor.opened.Version != "two" || daemon.opens != 1 {
			t.Errorf("the editor shows version %q of %q after %d opens", editor.opened.Version, editor.opened.SessionId, daemon.opens)
		}
		daemon = &testUrFileDaemon{version: "one", draft: "another's"}
		editor, view = restarted(daemon)
		for range 3 {
			editor.refresh(t.Context(), view)
		}
		if string(view.text) != "first" || editor.opened.SessionId != "before" || daemon.opens != 1 {
			t.Errorf("a draft of another's shows %q in %q after %d opens", string(view.text), editor.opened.SessionId, daemon.opens)
		}
		<-sidecar.RealClock{}.After(sidecar.DefaultFileEditorSettings().RetryInterval)
		editor.refresh(t.Context(), view)
		if daemon.opens != 2 {
			t.Errorf("a minute later the file was opened %d times", daemon.opens)
		}
		// what the person typed is over the version they read, and stays so
		daemon = &testUrFileDaemon{version: "two"}
		editor, view = restarted(daemon)
		view.edited = true
		editor.refresh(t.Context(), view)
		// and so does a merge that waits for their choice
		view.edited, view.text = false, []rune("a merge")
		editor.refresh(t.Context(), view)
		if daemon.opens != 0 || editor.opened.SessionId != "before" {
			t.Errorf("the text was moved to %q after %d opens", editor.opened.SessionId, daemon.opens)
		}
	})
}
