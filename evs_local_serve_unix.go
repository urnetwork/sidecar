//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension)) && unix

// An inherited blocking pipe cannot be interrupted by os.File.Close on Unix. Give the Git helper its own
// pollable descriptors so a pending read or write can end before the helper process exits.

package sidecar

import (
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Only adapt the helper process's own inherited pipes. The duplicates share descriptor flags with the originals.
func evsGitHelperStdio(stdin io.Reader, stdout io.Writer) (io.Reader, io.Writer, func(), error) {
	var cleanups []func()
	release := func() {
		for _, cleanup := range cleanups {
			cleanup()
		}
	}
	pipe := func(file *os.File) (*os.File, error) {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeNamedPipe == 0 || file.SetDeadline(time.Time{}) == nil {
			return file, err
		}
		fd := file.Fd()
		duplicate, err := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		if err := unix.SetNonblock(duplicate, true); err != nil {
			unix.Close(duplicate)
			return nil, err
		}
		pollable := os.NewFile(uintptr(duplicate), file.Name())
		cleanups = append(cleanups, func() {
			pollable.Close()
			unix.SetNonblock(int(fd), false)
		})
		return pollable, pollable.SetDeadline(time.Time{})
	}
	var err error
	if stdin == os.Stdin {
		stdin, err = pipe(os.Stdin)
	}
	if err == nil && stdout == os.Stdout {
		stdout, err = pipe(os.Stdout)
	}
	if err != nil {
		release()
		return nil, nil, nil, err
	}
	return stdin, stdout, release, nil
}
