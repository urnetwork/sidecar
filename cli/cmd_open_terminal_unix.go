//go:build darwin || linux

// Raw mode belongs only to the controlling terminal's descriptor.
package main

import (
	"bufio"
	"time"

	"golang.org/x/sys/unix"
)

// Use the existing controlling-terminal buffer.
func urFileSurface(tty urTty) (*bufio.Reader, int, int, error) {
	term, ok := tty.(*osTty)
	if !ok {
		return nil, 0, 0, errUrNoTty
	}
	// what the view writes from here on is its own drawing, each text in it cleaned as it is placed
	term.drawn = true
	return term.reader, int(term.file.Fd()), int(term.file.Fd()), nil
}

// Retain one terminal reader while still allowing idle editor updates.
func urFileInputReady(input int, remaining time.Duration) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(input), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, int(max(1, remaining.Milliseconds())))
	if err == unix.EINTR {
		return false, nil
	}
	return n > 0, err
}
