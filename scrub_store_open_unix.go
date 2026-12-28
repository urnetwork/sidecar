//go:build (linux || darwin) && !ios_extension && !sidecar_http && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// What a store's file says of itself on Linux and macOS (scrub_store_file.go).

package sidecar

import (
	"os"
	"syscall"
)

// How many names a file has, and whether it is this account's own.
func scrubStoreFileOwner(home *os.Root, name string, info os.FileInfo) (links uint64, owned bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(stat.Nlink), int(stat.Uid) == os.Geteuid()
}

// Has a swap in folder survive a power cut, where the file system can.
func scrubStoreSyncFolder(home *os.Root, folder string) {
	if opened, err := home.Open(folder); err == nil {
		_ = opened.Sync()
		opened.Close()
	}
}
