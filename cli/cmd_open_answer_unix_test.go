//go:build darwin || linux

// Answers a file's questions with real keys on a disposable pseudo-terminal.
package main

import (
	"bufio"
	"context"
	"errors"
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
