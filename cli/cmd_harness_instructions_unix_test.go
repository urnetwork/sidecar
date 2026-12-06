//go:build darwin || linux

// The Unix editor uses the real controlling terminal despite redirected input
// and output, and receives the temporary path as one literal argument.

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/creack/pty"
)

// Enters the helper case as a child with a controlling PTY and redirected Go streams.
func TestUrHarnessInstructionsUnixEditorTerminal(t *testing.T) {
	const helperPathEnv = "UR_TEST_INSTRUCTIONS_EDITOR_PATH"
	if path := os.Getenv(helperPathEnv); path != "" {
		null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer null.Close()
		stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
		os.Stdin, os.Stdout, os.Stderr = null, null, null
		defer func() { os.Stdin, os.Stdout, os.Stderr = stdin, stdout, stderr }()
		const editor = `/bin/sh -c 'test -t 0 && test -t 1 && test -t 2 && printf edited > "$1"' ur-editor`
		if err := editUrHarnessInstructionsOnTty(t.Context(), editor, path); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "instructions & kept.txt")
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestUrHarnessInstructionsUnixEditorTerminal$")
	child.Env = append(os.Environ(), helperPathEnv+"="+path)
	terminal, err := pty.Start(child)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	if err := child.Wait(); err != nil {
		t.Fatalf("the terminal editor helper failed: %v", err)
	}
	text, err := os.ReadFile(path)
	if err != nil || string(text) != "edited" {
		t.Fatalf("the editor did not receive the exact path: %q, %v", text, err)
	}
}
