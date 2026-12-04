//go:build darwin && !sidecar_http && !sidecar_page && !ios_extension

// The size darwin's statfs counts a disk's blocks in (storage_fs_unix.go).

package sidecar

import (
	"golang.org/x/sys/unix"
)

// A block's bytes.
func storageOsBlockByteCount(stat *unix.Statfs_t) uint64 {
	return uint64(stat.Bsize)
}
