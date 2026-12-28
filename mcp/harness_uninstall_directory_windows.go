//go:build (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"os"
	"syscall"
)

func localSkillDirectoryIdentity(f *os.File, _ os.FileInfo) (harnessFileIdentity, error) {
	var stat syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &stat); err != nil {
		return harnessFileIdentity{}, err
	}
	if stat.CreationTime == (syscall.Filetime{}) {
		return harnessFileIdentity{}, nil
	}
	return harnessFileIdentity{
		Device: uint64(stat.VolumeSerialNumber), Inode: uint64(stat.FileIndexHigh)<<32 | uint64(stat.FileIndexLow),
		BirthUnixNano: stat.CreationTime.Nanoseconds(),
	}, nil
}
