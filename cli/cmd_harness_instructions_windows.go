//go:build windows

// Editing standing instructions with the Windows controlling console.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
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

// The configured temp location cannot hold the plaintext privately.
var errUrHarnessInstructionsWindowsPrivacy = errors.New("the Windows temp location cannot protect the standing instructions for the current user")

// Creates the edit directory with an inheritable DACL for the current user.
// The protected DACL keeps a shared temp directory's grants off the edit.
func makeUrHarnessInstructionsEditDirectory() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := user.User.Sid.String()
	attributes, err := urHarnessInstructionsWindowsSecurity("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return "", err
	}
	dir := filepath.Join(os.TempDir(), "ur-harness-instructions-"+sidecar.NewId().String())
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	if err := windows.CreateDirectory(name, attributes); err != nil {
		return "", err
	}
	return dir, nil
}

// Holds the actual directory against replacement until the editor finishes.
// Checks both the directory and its new, empty file before sending plaintext
// through the same file handle that passed the checks.
func prepareUrHarnessInstructionsEditFile(path, text string) (func(), error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid
	dirName, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	dir, err := windows.CreateFile(dirName, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	release := func() { windows.CloseHandle(dir) }
	ready := false
	defer func() {
		if !ready {
			release()
		}
	}()
	if err := verifyUrHarnessInstructionsWindowsEditHandle(dir, sid, true); err != nil {
		return nil, err
	}
	fileName, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Set the owner explicitly. The DACL is inherited from the held directory.
	attributes, err := urHarnessInstructionsWindowsSecurity("O:" + sid.String())
	if err != nil {
		return nil, err
	}
	file, err := windows.CreateFile(fileName, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		0, attributes, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(file)
	if err := verifyUrHarnessInstructionsWindowsEditHandle(file, sid, false); err != nil {
		return nil, err
	}
	var written uint32
	if err := windows.WriteFile(file, []byte(text), &written, nil); err != nil {
		return nil, err
	}
	if written != uint32(len(text)) {
		return nil, io.ErrShortWrite
	}
	ready = true
	return release, nil
}

// Packs an owner and, where supplied, a DACL for a Windows creation call.
func urHarnessInstructionsWindowsSecurity(sddl string) (*windows.SecurityAttributes, error) {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	return attributes, nil
}

// Verifies the kind, filesystem and security descriptor of the opened object.
func verifyUrHarnessInstructionsWindowsEditHandle(handle windows.Handle, sid *windows.SID, directory bool) error {
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, nil, 0); err != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return errUrHarnessInstructionsWindowsPrivacy
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		(!directory && (info.FileSizeHigh != 0 || info.FileSizeLow != 0)) {
		return errUrHarnessInstructionsWindowsPrivacy
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !urHarnessInstructionsWindowsOwnerOnly(descriptor, sid, directory) {
		return errUrHarnessInstructionsWindowsPrivacy
	}
	return nil
}

// Requires a single direct, inheritable full-access grant for the directory or
// its effective inherited grant on the file, both owned by the current SID.
func urHarnessInstructionsWindowsOwnerOnly(descriptor *windows.SECURITY_DESCRIPTOR, sid *windows.SID, directory bool) bool {
	if descriptor == nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return false
	}
	control, _, err := descriptor.Control()
	if err != nil || (control&windows.SE_DACL_PROTECTED != 0) != directory {
		return false
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return false
	}
	var allow *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &allow); err != nil || allow == nil || allow.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	flags := uint8(windows.INHERITED_ACE)
	if directory {
		flags = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}
	// FILE_ALL_ACCESS is the SDDL FA mask for a file or directory.
	const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	allowedSid := (*windows.SID)(unsafe.Pointer(&allow.SidStart))
	return allow.Header.AceFlags == flags && allow.Mask == fileAllAccess && allowedSid.IsValid() && allowedSid.Equals(sid)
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
