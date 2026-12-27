//go:build windows && !ios_extension && !sidecar_http && !sdk_mobile_bind

// What a store's file says of itself on Windows, and whether another program has it open (DESIGN-COMPUTE §37.13's there
// row): an open that shares with nobody is refused while anyone has it.

package sidecar

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// How many names a file has, and whether it is this account's own, which Windows' own access rules decide at the swap.
func scrubStoreFileOwner(home *os.Root, name string, info os.FileInfo) (links uint64, owned bool) {
	file, err := home.Open(name)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	held := windows.ByHandleFileInformation{}
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &held); err != nil {
		return 0, false
	}
	return uint64(held.NumberOfLinks), true
}

// Windows writes a folder's entry with the swap.
func scrubStoreSyncFolder(home *os.Root, folder string) {
}

// Whether a program has the file at name open. known is false where it could not be asked.
func scrubStoreOpenElsewhere(name string) (held bool, known bool) {
	pointer, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, false
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return true, true
	}
	if err != nil {
		return false, false
	}
	windows.CloseHandle(handle)
	return false, true
}
