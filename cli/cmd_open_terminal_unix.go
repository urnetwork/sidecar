//go:build darwin || linux

// Raw mode belongs only to the controlling terminal's descriptor.
package cli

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

// Has a question of tty's wait by wait, and not by reading.
func urTtyWaits(tty urTty, wait func(input int) error) {
	if term, ok := tty.(*osTty); ok {
		term.wait = wait
	}
}

// Has a terminal act on the sequences that a view draws with, as every one here does.
func urTerminalDraws(int) (restore func()) { return func() {} }

// Shows what is typed at a terminal, or not.
func setUrTerminalEcho(input int, on bool) error {
	termios, err := unix.IoctlGetTermios(input, ttyGetTermios)
	if err != nil {
		return err
	}
	if termios.Lflag &^= unix.ECHO; on {
		termios.Lflag |= unix.ECHO
	}
	return unix.IoctlSetTermios(input, ttySetTermios, termios)
}

// Retain one terminal reader while still allowing idle editor updates.
func urFileInputReady(input int, remaining time.Duration) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(input), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, int(max(1, remaining.Milliseconds())))
	if err == nil && fds[0].Revents&unix.POLLNVAL != 0 && input < unix.FD_SETSIZE {
		// macOS polls no /dev/tty, and would have the caller wait in its read. It selects one
		inputs, wait := unix.FdSet{}, unix.NsecToTimeval(max(time.Millisecond, remaining).Nanoseconds())
		inputs.Set(input)
		n, err = unix.Select(input+1, &inputs, nil, nil, &wait)
	}
	if err == unix.EINTR {
		return false, nil
	}
	return n > 0, err
}
