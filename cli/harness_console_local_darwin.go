// Reads the controlling tty device of this process on Darwin.
package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The kernel's controlling device identifies the slave independently of the standard descriptors.
func urHarnessConsoleControllingDevice() (uint32, error) {
	process, err := unix.SysctlKinfoProc("kern.proc.pid", unix.Getpid())
	if err != nil {
		return 0, err
	}
	if process.Eproc.Tdev == -1 {
		return 0, unix.ENOTTY
	}
	return uint32(process.Eproc.Tdev), nil
}

// Finds the admitted direct character device in devfs so I/O stays on that node.
func urHarnessConsoleLocalPath(_ *os.File, admitted unix.Stat_t) string {
	entries, err := os.ReadDir("/dev")
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeCharDevice == 0 {
			continue
		}
		path := filepath.Join("/dev", entry.Name())
		var stat unix.Stat_t
		if unix.Lstat(path, &stat) == nil && urHarnessConsoleSameDevice(admitted, stat) {
			return path
		}
	}
	return ""
}

// Native ioctl for checking the shell's line discipline before entering raw mode.
const urHarnessConsoleReadTermios = unix.TIOCGETA
