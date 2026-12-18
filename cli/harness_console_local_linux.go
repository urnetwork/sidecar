// Reads the controlling tty device of this process on Linux.
package main

import (
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// Resolves the tty driver device behind the kernel's controlling tty alias.
func urHarnessConsoleControllingDevice() (uint32, error) {
	fd, err := unix.Open(urHarnessConsoleControllingPath, unix.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	return unix.IoctlGetUint32(fd, unix.TIOCGDEV)
}

// Resolves the inherited device's direct path while the descriptor is held.
func urHarnessConsoleLocalPath(file *os.File, _ unix.Stat_t) string {
	connection, err := file.SyscallConn()
	if err != nil {
		return ""
	}
	var path string
	if err := connection.Control(func(fd uintptr) {
		path, _ = os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10))
	}); err != nil || !filepath.IsAbs(path) {
		return ""
	}
	return path
}

// Native ioctl for checking the shell's line discipline before entering raw mode.
const urHarnessConsoleReadTermios = unix.TCGETS
