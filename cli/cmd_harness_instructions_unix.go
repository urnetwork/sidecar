//go:build darwin || linux

// Editing standing instructions on the Unix controlling terminal.

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Creates an owner-only directory for the plaintext edit and its backups.
func makeUrHarnessInstructionsEditDirectory() (string, error) {
	return os.MkdirTemp("", "ur-harness-instructions-")
}

// Writes the editor's initial contents inside its owner-only directory.
func prepareUrHarnessInstructionsEditFile(path, text string) (func(), error) {
	return nil, os.WriteFile(path, []byte(text), 0o600)
}

// Launches $EDITOR, with its arguments if supplied, on /dev/tty. The file's
// name is a separate shell argument, independent of the editor expression.
func editUrHarnessInstructionsOnTty(ctx context.Context, editor, path string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	if strings.TrimSpace(editor) == "" {
		editor = "vi"
	}
	command := exec.CommandContext(ctx, "/bin/sh", "-c", `exec `+editor+` "$1"`, "ur harness instructions edit", path)
	command.Stdin, command.Stdout, command.Stderr = tty, tty, tty
	if err := command.Run(); err != nil {
		return fmt.Errorf("the standing instructions editor failed: %w", err)
	}
	return nil
}
