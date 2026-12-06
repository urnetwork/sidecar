//go:build windows

// The Windows editor receives console handles and an independent pathname.

package main

import (
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// The command exposes no shell syntax and gives all three standard streams to
// the console, even when the configured program and pathname contain spaces.
func TestUrHarnessInstructionsWindowsEditorCommand(t *testing.T) {
	console := &osTty{in: &os.File{}, out: &os.File{}}
	const editor = `C:\Example Tools\editor.exe`
	const path = `C:\Temp Dir\instructions & kept.txt`
	command, err := urHarnessInstructionsWindowsEditor(t.Context(), console, `"`+editor+`" --wait "terminal mode"`, path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(command.Args, []string{editor, "--wait", "terminal mode", path}) ||
		command.Stdin != console.in || command.Stdout != console.out || command.Stderr != console.out {
		t.Fatalf("editor arguments or console streams: %+v", command)
	}
	for _, missing := range []string{"", `"" --wait`, "editor\x00.exe"} {
		if command, err := urHarnessInstructionsWindowsEditor(t.Context(), console, missing, path); command != nil ||
			!errors.Is(err, errUrHarnessInstructionsWindowsEditor) {
			t.Fatalf("invalid EDITOR %q gave %v, %v", missing, command, err)
		}
	}
}

// The temp directory never inherits an unrelated user's access to the
// instructions or to editor backups.
func TestUrHarnessInstructionsWindowsEditDirectory(t *testing.T) {
	dir, err := makeUrHarnessInstructionsEditDirectory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	descriptor, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := descriptor.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("the edit directory inherited permissions: %x, %v", control, err)
	}
}
