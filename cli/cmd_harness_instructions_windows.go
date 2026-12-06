//go:build windows

// Editing standing instructions with the Windows controlling console.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
)

// Requires an editor command that stays open until the edit is complete.
var errUrHarnessInstructionsWindowsEditor = errors.New("set EDITOR to a Windows editor command that waits for the file to close")

// Creates the edit directory with an inheritable DACL for the current user.
// The protected DACL keeps a shared temp directory's grants off the edit.
func makeUrHarnessInstructionsEditDirectory() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;OICI;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return "", err
	}
	dir := filepath.Join(os.TempDir(), "ur-harness-instructions-"+sidecar.NewId().String())
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	if err := windows.CreateDirectory(name, &attributes); err != nil {
		return "", err
	}
	return dir, nil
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
