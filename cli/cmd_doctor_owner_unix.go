//go:build unix

// File ownership comes from the directory entry, never a pathname supplied by another user.
package main

import (
	"os"
	"syscall"
)

// Only the effective user may repair this directory or file.
func urDoctorOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}
