//go:build windows && !ios_extension && !sidecar_http

package sidecar

// What tests ask of this system's disk that Windows does its own way: it has no file modes, and refuses what another
// handle holds.

import (
	"crypto/rand"
	"io"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Keeps the directory at path from being read until allow, as a program that has it open for itself alone does.
func denyTestDirectory(t *testing.T, path string) (allow func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	held := true
	allow = func() {
		if held {
			held = false
			windows.CloseHandle(handle)
		}
	}
	t.Cleanup(allow)
	return allow
}

// The file's content, read while it may be removed: Windows removes no file that another handle has open without leave
// for it, which os.ReadFile's doesn't give, and the store tries again only a minute later.
func ReadRemovableTestFile(path string) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	return io.ReadAll(file)
}

// A directory that is this user's alone, as what lies in a user's profile is.
func privateTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := CreateFileEditorDirectory("sidecar-test-" + rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return directory
}

// Checks that the file at path, in a private directory, is open to this user and to nobody else: its access list is the
// directory's, which Go's mode, 0666 for every file that may be written, says nothing of.
func checkTestPrivateFile(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%s has no access list: %v", path, err)
	}
	for index := range uint32(dacl.AceCount) {
		var entry *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &entry); err != nil {
			t.Fatal(err)
		}
		if sid := (*windows.SID)(unsafe.Pointer(&entry.SidStart)); entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.Equals(user.User.Sid) {
			t.Errorf("%s is open to others than its user: %s", path, descriptor)
		}
	}
}
