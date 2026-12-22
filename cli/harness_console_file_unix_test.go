//go:build darwin || linux

// Drive the editor's actual terminal decoder on a disposable raw PTY.
package main

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// Editing and saving retains the inserted newline and tab.
func TestUrOpenConsoleKeysOnPty(t *testing.T) {
	testUrOpenConsoleKeys(t, testUrOpenConsoleKeysCase{name: "edit", keys: "a\r\t\x03\x1a\x19\x13", action: "save", text: "a\n\t"})
}

// Escape leaves the editor after finding both matches.
func TestUrOpenConsoleKeysOnPtyFind(t *testing.T) {
	testUrOpenConsoleKeys(t, testUrOpenConsoleKeysCase{name: "find", keys: "aba\x06a\x1b", action: "leave", text: "aba", matches: 2})
}

// Detaching preserves the current draft.
func TestUrOpenConsoleKeysOnPtyDetach(t *testing.T) {
	testUrOpenConsoleKeys(t, testUrOpenConsoleKeysCase{name: "detach", keys: "kept\x04", action: "detach", text: "kept"})
}

// The export action retains the full draft.
func TestUrOpenConsoleKeysOnPtyExport(t *testing.T) {
	testUrOpenConsoleKeys(t, testUrOpenConsoleKeysCase{name: "export", keys: "data\x05", action: "export", text: "data"})
}

// A terminal key sequence and its expected draft and editor state.
type testUrOpenConsoleKeysCase struct {
	name    string
	keys    string
	action  string
	text    string
	matches int
}

// Enter and Tab insert text. Ctrl-C never mutates the file. Ctrl-D
// detaches, while Escape returns to the prompt even from Find.
func testUrOpenConsoleKeys(t *testing.T, example testUrOpenConsoleKeysCase) {
	t.Helper()
	t.Logf("keys for %s", example.name)
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 100, Rows: 8}); err != nil {
		t.Fatal(err)
	}
	fd := int(slave.Fd())
	state, err := term.MakeRaw(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer term.Restore(fd, state)
	tty := &osTty{file: slave, reader: bufio.NewReader(slave)}
	var persisted string
	editor := &urFileEditor{console: true, tty: tty, opened: &sidecar.FileEditorResult{Path: "a.md", State: "opened", SessionId: "ours", EditByteCount: 1024}, call: func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		if method != "files.draft" || args.SessionId != "ours" {
			return nil, errors.New("wrong session or action")
		}
		persisted = args.Text
		return &sidecar.FileEditorAnswer{}, nil
	}}
	if _, err := master.WriteString(example.keys); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	view := &urFileView{}
	queue := editor.checkpoints(ctx)
	action, err := editor.editKeys(ctx, tty.reader, fd, fd, view, queue)
	close(queue.updates)
	if finish := <-queue.done; finish != nil {
		t.Fatal(finish)
	}
	if err != nil || action != example.action || string(view.text) != example.text || persisted != example.text || view.matches != example.matches {
		t.Fatalf("action %q, text %q, draft %q, matches %d, err %v", action, string(view.text), persisted, view.matches, err)
	}
	if !strings.Contains(editor.status(view), "unsaved") {
		t.Fatal("missing draft status")
	}
}
