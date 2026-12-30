//go:build (!ios || macos) && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"os"
	"syscall"
)

func localSkillDirectoryIdentity(_ *os.File, info os.FileInfo) (harnessFileIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return harnessFileIdentity{}, nil
	}
	return harnessFileIdentity{Device: uint64(stat.Dev), Inode: stat.Ino, BirthUnixNano: stat.Birthtimespec.Nano()}, nil
}
