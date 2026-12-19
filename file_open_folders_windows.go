//go:build windows && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Windows' directory snapshots do not include the volume and file
// index. Read those from the handle in the already confined root.
package sidecar

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// The data is needed only for the sealed restart cache.
func init() {
	fileFolderDiskId = fileFolderWindowsId
}

// The entry must still be the one observed by the names scan. Never
// accept a reparse point or a different file in its place.
func fileFolderWindowsId(root *os.Root, name string, expected os.FileInfo) (uint64, uint64) {
	if root == nil || expected == nil || expected.Mode()&os.ModeSymlink != 0 || !indexNameAllowed(name) {
		return 0, 0
	}
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return 0, 0
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(current, expected) || current.Size() != expected.Size() || !current.ModTime().Equal(expected.ModTime()) {
		return 0, 0
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return 0, 0
	}
	return uint64(info.VolumeSerialNumber), uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)
}
