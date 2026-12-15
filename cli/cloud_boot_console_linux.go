//go:build linux && !android

// Only the cloud VM's Linux daemon opens a serial device. No console descriptor survives the call.

package main

import (
	"golang.org/x/sys/unix"
)

// The serial port a cloud VM's first start writes its boot line to (cloud_boot.go).
var cloudBootSerialWrite = writeCloudBootSerial

// Open only an existing terminal, without acquiring it as a controlling terminal. A single
// nonblocking write leaves any short record unterminated, so the wizard ignores that fragment.
func writeCloudBootSerial(device string, line []byte) (int, error) {
	fd, err := unix.Open(device, unix.O_WRONLY|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
		unix.Close(fd)
		return 0, err
	}
	count, writeErr := unix.Write(fd, line)
	closeErr := unix.Close(fd)
	if writeErr != nil {
		return count, writeErr
	}
	return count, closeErr
}
