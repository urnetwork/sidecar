//go:build darwin || linux

package bash

import (
	"os"
	"syscall"
)

// How much the disk under a folder holds, and how much of it a person's programs may still take.
func diskSpace(root *os.Root) (total int64, free int64, err error) {
	stat := syscall.Statfs_t{}
	if err := syscall.Statfs(root.Name(), &stat); err != nil {
		return 0, 0, err
	}
	return int64(stat.Blocks) * int64(stat.Bsize), int64(stat.Bavail) * int64(stat.Bsize), nil
}
