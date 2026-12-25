//go:build darwin || linux

// Answers a file's questions with real keys on a disposable pseudo-terminal.
package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// In the console Enter answers, Escape and Ctrl-D go where they go everywhere, and Ctrl-C clears the prompt's text and
// the answer so far. Pasted keys are text, and an arrow is none.
func TestUrOpenAnswerKeysOnPty(t *testing.T) {
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	// the keys arrive before the question turns the line discipline off
	state, err := term.MakeRaw(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer term.Restore(int(slave.Fd()), state)
	tty := &osTty{file: slave, reader: bufio.NewReader(slave)}
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	for _, c := range []struct {
		keys    string
		answer  string
		err     error
		cleared int
	}{
		{keys: "\r"},
		{keys: "12\x7f3\r", answer: "13"},
		{keys: "ab\x03c\r", answer: "c", cleared: 1},
		{keys: "a\x1b[A\x1b[200~b\r\x04c" + urHarnessPasteEnd + "\r", answer: "abc"},
		{keys: "a\x1b", err: errUrFilePrompt},
		{keys: "a\x04", err: errUrFileDetach},
	} {
		cleared := 0
		editor := &urFileEditor{console: true, tty: tty, clear: func(context.Context) error { cleared++; return nil }}
		if _, err := master.WriteString(c.keys); err != nil {
			t.Fatal(err)
		}
		answer, err := editor.ask(ctx, "Open number ")
		if !errors.Is(err, c.err) || c.err == nil && answer != c.answer || cleared != c.cleared {
			t.Errorf("%q answered %q, cleared %d times: %v", c.keys, answer, cleared, err)
		}
	}
}

// A Ctrl-C the daemon did not take clears the prompt at the next one, and one it took is not asked again.
func TestUrOpenClearsThePrompt(t *testing.T) {
	away, calls := errors.New("no daemon"), 0
	editor := &urFileEditor{opened: &sidecar.FileEditorResult{}, clear: func(context.Context) error {
		if calls++; calls == 1 {
			return away
		}
		return nil
	}}
	for range 3 {
		editor.clearPrompt(t.Context())
	}
	if calls != 2 {
		t.Fatalf("asked the daemon %d times", calls)
	}
}

// Export offers the file's name in the folder ur was started in, and Enter takes the offer. A copy that stands there is
// replaced only on a yes.
func TestUrOpenExportOffersTheFolder(t *testing.T) {
	t.Chdir(t.TempDir())
	target, err := filepath.Abs("123.md")
	if err != nil {
		t.Fatal(err)
	}
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	state, err := term.MakeRaw(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer term.Restore(int(slave.Fd()), state)
	const end = "nothing more is asked"
	shown := make(chan string, 1)
	go func() {
		var text strings.Builder
		reader := bufio.NewReader(master)
		for !strings.HasSuffix(text.String(), end) {
			b, err := reader.ReadByte()
			if err != nil {
				break
			}
			text.WriteByte(b)
		}
		shown <- text.String()
	}()
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	for _, c := range []struct{ keys, content, holds string }{
		{keys: "\r", content: "first", holds: "first"},
		{keys: "\r\r", content: "second", holds: "first"},
		{keys: "\ry\r", content: "third", holds: "third"},
		{keys: "other.md\r", content: "fourth", holds: "third"},
	} {
		exports := 0
		editor := &urFileEditor{console: true, tty: &osTty{file: slave, reader: bufio.NewReader(slave)},
			opened: &sidecar.FileEditorResult{SessionId: "editor", Path: "ur://dana/notes/notes/123.md"},
			call: func(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
				if method == "files.export" {
					exports++
					return &sidecar.FileEditorAnswer{Export: &sidecar.FileExportData{Ticket: "ticket", Content: []byte(c.content)}}, nil
				}
				if method != "files.disclose" || args.Destination == nil || args.Destination.Kind != "folder" || args.Destination.Target != filepath.Base(filepath.Dir(target)) {
					return nil, errors.New("wrong operation")
				}
				return &sidecar.FileEditorAnswer{}, nil
			}}
		if _, err := master.WriteString(c.keys); err != nil {
			t.Fatal(err)
		}
		copied, err := editor.export(ctx)
		if err != nil || (copied != "") != (exports == 1) || copied != "" && filepath.Base(copied) != "123.md" && copied != "other.md" {
			t.Fatalf("export with %q wrote %q in %d exports: %v", c.keys, copied, exports, err)
		}
		if holds, err := os.ReadFile(target); err != nil || string(holds) != c.holds || c.content != c.holds && c.keys == "\r\r" && exports != 0 {
			t.Errorf("after %q the folder's copy holds %q, %v, with %d exports", c.keys, holds, err, exports)
		}
	}
	if other, err := os.ReadFile("other.md"); err != nil || string(other) != "fourth" {
		t.Errorf("the typed name holds %q, %v", other, err)
	}
	if _, err := slave.WriteString(end); err != nil {
		t.Fatal(err)
	}
	if asked := <-shown; strings.Count(asked, sidecar.FileExportWarning+"\r\nExport to ["+target+"] ") != 4 || strings.Count(asked, "Replace "+target+"? [y/N] ") != 2 {
		t.Errorf("the exports asked %q", asked)
	}
}
