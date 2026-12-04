//go:build linux && !sidecar_http && !sidecar_page && !ios_extension

// The size Linux's statfs counts a disk's blocks in, Android's too (storage_fs_unix.go).

package sidecar

import (
	"golang.org/x/sys/unix"
)

// A block's bytes: the fragment size the counts are in, or the block size where the disk reports no fragment size.
func storageOsBlockByteCount(stat *unix.Statfs_t) uint64 {
	if 0 < stat.Frsize {
		return uint64(stat.Frsize)
	}
	return uint64(stat.Bsize)
}
