//go:build windows && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Recovery never treats lack of access to the terminal process as proof
// that the process has exited.
package sidecar

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Return true only for a missing process or an observed exit.
func fileLeaseExited(pid int) bool {
	if pid <= 0 || int(uint32(pid)) != pid {
		return false
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer windows.CloseHandle(handle)
	status, err := windows.WaitForSingleObject(handle, 0)
	return err == nil && status == windows.WAIT_OBJECT_0
}

// The directory inherits no access from a shared parent.
func fileLeaseDirectory() (string, error) {
	return CreateFileEditorDirectory("ur-open-" + newFileIdentity().String())
}

// A link or a changed file id must never authorize recovery.
func fileLeasePin(path string, info os.FileInfo) (uint64, uint64, func(), error) {
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0, 0, nil, ErrFileEditorReadOnly
	}
	return fileEditorPinDirectory(path)
}

// The outer lease keeps a separate verified directory handle.
func fileLeaseWrite(path string, data []byte) error {
	release, err := CreateFileEditorCopy(path, data)
	if err != nil {
		return err
	}
	release()
	return nil
}
