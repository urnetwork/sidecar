//go:build (darwin || linux) && !ios_extension && !sidecar_http

// The native no-follow open for app support attachments, including iOS and Android. Each step opens one name relative
// to a pinned directory descriptor from the caller's root. Only a single-link regular file can be read.

package sidecar

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// A relative name fits within the native path limit including its terminating NUL. Each component after the first
// needs at least two bytes, including its separator, which also bounds the depth of the descriptor walk.
const supportSendFilePathMaxByteCount = unix.PathMax - 1

// Opens one validated relative name. The rooted lookups check the object's identity under the original authority.
// The descriptor walk chooses which file to read and never follows a symbolic link, even if a name changes during it.
func openSupportSendFile(root *os.Root, relative string) (*os.File, os.FileInfo) {
	rooted, err := root.Lstat(relative)
	if err != nil || !rooted.Mode().IsRegular() {
		return nil, nil
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, nil
	}
	defer func() { directory.Close() }()
	for part := range strings.SplitSeq(filepath.Dir(relative), string(filepath.Separator)) {
		if part == "." {
			break
		}
		fd, err := unix.Openat(int(directory.Fd()), part, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, nil
		}
		directory.Close()
		directory = os.NewFile(uintptr(fd), part)
	}

	name := filepath.Base(relative)
	var before unix.Stat_t
	if err := unix.Fstatat(int(directory.Fd()), name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 {
		return nil, nil
	}
	// NOFOLLOW also covers the time between Fstatat and Openat. NONBLOCK keeps a replacement FIFO from waiting.
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || after.Mode&unix.S_IFMT != unix.S_IFREG || after.Nlink != 1 ||
		before.Dev != after.Dev || before.Ino != after.Ino {
		unix.Close(fd)
		return nil, nil
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err != nil || !os.SameFile(rooted, info) {
		file.Close()
		return nil, nil
	}
	// A directory can move after we pin it. Check that the opened object is still named under the original root.
	current, err := root.Lstat(relative)
	if err != nil || !os.SameFile(current, info) {
		file.Close()
		return nil, nil
	}
	return file, info
}
