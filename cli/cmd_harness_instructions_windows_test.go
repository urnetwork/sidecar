//go:build windows

// The Windows editor receives console handles and an independent pathname.

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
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

// The actual directory grants inheritable access to the current user alone,
// and its empty child inherits exactly that access before any text is written.
func TestUrHarnessInstructionsWindowsEditDirectory(t *testing.T) {
	dir, err := makeUrHarnessInstructionsEditDirectory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "instructions.txt")
	release, err := prepareUrHarnessInstructionsEditFile(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range []struct {
		path      string
		directory bool
	}{
		{path: dir, directory: true},
		{path: path},
	} {
		descriptor, err := windows.GetNamedSecurityInfo(current.path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || !sidecar.FileEditorOwnerOnly(descriptor, user.User.Sid, current.directory) {
			t.Fatalf("unexpected Windows edit permissions for directory=%v: %v", current.directory, err)
		}
	}
}

// A protected bit cannot make a wrong SID, partial grant, added principal or
// a non-inherited child grant acceptable.
func TestUrHarnessInstructionsWindowsEditAclRefusals(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	for _, row := range []struct {
		name      string
		dacl      string
		directory bool
	}{
		{name: "wrong trustee", dacl: "D:P(A;OICI;FA;;;WD)", directory: true},
		{name: "partial mask", dacl: "D:P(A;OICI;FR;;;" + sid + ")", directory: true},
		{name: "extra reader", dacl: "D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FR;;;WD)", directory: true},
		{name: "missing protection", dacl: "D:(A;OICI;FA;;;" + sid + ")", directory: true},
		{name: "direct file grant", dacl: "D:(A;;FA;;;" + sid + ")"},
	} {
		descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + row.dacl)
		if err != nil {
			t.Fatalf("%s descriptor: %v", row.name, err)
		}
		if sidecar.FileEditorOwnerOnly(descriptor, user.User.Sid, row.directory) {
			t.Fatalf("%s unexpectedly admitted plaintext", row.name)
		}
	}
}

// If the temp directory does not enforce the required permissions, the edit
// never creates a file in it or stages any of the fixture's plaintext.
func TestUrHarnessInstructionsWindowsNoPlaintextInUnverifiedDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instructions.txt")
	if release, err := prepareUrHarnessInstructionsEditFile(path, "local fixture text"); !errors.Is(err, errUrHarnessInstructionsWindowsPrivacy) {
		if release != nil {
			release()
		}
		t.Fatalf("unverified directory returned %v", err)
	}
	if info, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unverified directory held an edit file: %v, %v", info, err)
	}
}
