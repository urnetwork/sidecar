//go:build !ios_extension && !sidecar_http && windows

// Which file an ignored file of a worktree is and when anything of it last changed, on Windows, where only an open file
// says it.

package sidecar

import (
	"io"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows' FILE_BASIC_INFO.
type threadDropBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	_              uint32
}

// 1970 as Windows counts time, in tenths of a microsecond since 1601.
const threadDropEpoch1970 = 116444736000000000

// The id of the file open opens and the time of its last change, which no usual program sets. False where its disk
// keeps none, as FAT does.
func threadDropChangeOf(info fs.FileInfo, open func() (io.ReadCloser, error)) (id uint64, changed int64, ok bool) {
	opened, err := open()
	if err != nil {
		return 0, 0, false
	}
	defer opened.Close()
	file, isFile := opened.(*os.File)
	if !isFile {
		return 0, 0, false
	}
	basic, named := threadDropBasicInfo{}, windows.ByHandleFileInformation{}
	handle := windows.Handle(file.Fd())
	if windows.GetFileInformationByHandleEx(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&basic)), uint32(unsafe.Sizeof(basic))) != nil ||
		windows.GetFileInformationByHandle(handle, &named) != nil {
		return 0, 0, false
	}
	id = uint64(named.FileIndexHigh)<<32 | uint64(named.FileIndexLow)
	return id, (basic.ChangeTime - threadDropEpoch1970) * 100, id != 0 && basic.ChangeTime != 0
}
