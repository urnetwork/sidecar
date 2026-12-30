//go:build !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"os"

	"golang.org/x/sys/unix"
)

func localSkillDirectoryIdentity(f *os.File, _ os.FileInfo) (harnessFileIdentity, error) {
	var stat unix.Statx_t
	const mask = unix.STATX_BTIME | unix.STATX_INO
	err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, mask, &stat)
	if err == unix.ENOSYS || err == unix.EOPNOTSUPP || err == unix.EINVAL || err == unix.EPERM {
		return harnessFileIdentity{}, nil
	}
	if err != nil {
		return harnessFileIdentity{}, err
	}
	if stat.Mask&mask != mask {
		return harnessFileIdentity{}, nil
	}
	return harnessFileIdentity{
		Device: unix.Mkdev(stat.Dev_major, stat.Dev_minor), Inode: stat.Ino,
		BirthUnixNano: stat.Btime.Sec*1e9 + int64(stat.Btime.Nsec),
	}, nil
}
