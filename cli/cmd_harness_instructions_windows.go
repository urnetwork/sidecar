//go:build windows

// Editing standing instructions with the Windows controlling console.

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
)

// Requires an editor command that stays open until the edit is complete.
var errUrHarnessInstructionsWindowsEditor = errors.New("set EDITOR to a Windows editor command that waits for the file to close")

// Both editors reject a directory whose permissions cannot be verified.
var errUrHarnessInstructionsWindowsPrivacy = sidecar.ErrFileEditorWindowsPrivacy

// Use the same current-user DACL for both kinds of edit.
func makeUrHarnessInstructionsEditDirectory() (string, error) {
	return sidecar.CreateFileEditorDirectory("ur-harness-instructions-" + sidecar.NewId().String())
}

// Keep a handle against directory replacement throughout the edit.
func prepareUrHarnessInstructionsEditFile(path, text string) (func(), error) {
	return sidecar.CreateFileEditorCopy(path, []byte(text))
}

// Launches $EDITOR with the same CONIN$ and CONOUT$ used to take confirmation.
func editUrHarnessInstructionsOnTty(ctx context.Context, editor, path string) error {
	tty, err := openOsTty()
	if err != nil {
		return fmt.Errorf("standing instructions require the Windows console: %w", err)
	}
	defer tty.Close()
	command, err := urHarnessInstructionsWindowsEditor(ctx, tty.(*osTty), editor, path)
	if err != nil {
		return err
	}
	if err := command.Run(); err != nil {
		return fmt.Errorf("the standing instructions editor failed: %w", err)
	}
	return nil
}

// Parses a Windows editor command and appends the edit path as one argument.
func urHarnessInstructionsWindowsEditor(ctx context.Context, console *osTty, editor, path string) (*exec.Cmd, error) {
	args, err := windows.DecomposeCommandLine(strings.TrimSpace(editor))
	if err != nil || len(args) == 0 || args[0] == "" {
		return nil, errUrHarnessInstructionsWindowsEditor
	}
	command := exec.CommandContext(ctx, args[0], append(args[1:], path)...)
	command.Stdin, command.Stdout, command.Stderr = console.in, console.out, console.out
	return command, nil
}
