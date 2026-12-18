//go:build windows

// Check both objects from the terminal before it launches the editor.
package main

import (
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
)

// Only the current Windows user may have access to the leased copy.
func init() {
	urVerifyEditorCopy = urVerifyWindowsEditorCopy
}

// Never hand an editor a wider grant than the daemon created.
func urVerifyWindowsEditorCopy(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	for _, name := range []string{filepath.Dir(path), path} {
		descriptor, err := windows.GetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil || !sidecar.FileEditorOwnerOnly(descriptor, user.User.Sid, name != path) {
			return sidecar.ErrFileEditorWindowsPrivacy
		}
	}
	return nil
}
