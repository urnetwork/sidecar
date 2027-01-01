//go:build windows

package sidecar

import (
	"os"

	"golang.org/x/sys/windows"
)

// Cuts a file opened O_APPEND to byteCount. What is appended next lands at the new end.
//
// On Windows a file opened O_APPEND has the right to append and not the one to write, which is what makes its writes
// append, and a cut is refused without the right to write: ERROR_ACCESS_DENIED. So the cut has a handle of its own, made
// from the open file, which a rename over its path doesn't change.
func truncateAppendFile(file *os.File, byteCount int64) error {
	connection, err := file.SyscallConn()
	if err != nil {
		return err
	}
	writable := windows.InvalidHandle
	if controlErr := connection.Control(func(handle uintptr) {
		reopened, _, callErr := stateReOpenFile.Call(handle, windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, 0)
		if writable = windows.Handle(reopened); writable == windows.InvalidHandle {
			err = &os.PathError{Op: "reopen", Path: file.Name(), Err: callErr}
		}
	}); controlErr != nil {
		return controlErr
	}
	if err != nil {
		return err
	}
	cut := os.NewFile(uintptr(writable), file.Name())
	defer cut.Close()
	return cut.Truncate(byteCount)
}

var stateReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")
