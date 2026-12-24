//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import "os"

// How much room the disk of a directory has left, false where that can't be told.
func harnessKeptFreeByteCount(path string) (int64, bool) {
	directory, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer directory.Close()
	disk, err := storageOsDiskSpace(directory)
	if err != nil {
		return 0, false
	}
	return disk.FreeByteCount, true
}
