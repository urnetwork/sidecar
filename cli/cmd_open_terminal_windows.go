//go:build windows

// Windows' input and display have separate console handles.
package cli

import (
	"bufio"
	"time"

	"golang.org/x/sys/windows"
)

// Use console handles even when stdin or stdout were redirected.
func urFileSurface(tty urTty) (*bufio.Reader, int, int, error) {
	term, ok := tty.(*osTty)
	if !ok {
		return nil, 0, 0, errUrNoTty
	}
	// what the view writes from here on is its own drawing, each text in it cleaned as it is placed
	term.drawn = true
	return term.reader, int(term.in.Fd()), int(term.out.Fd()), nil
}

// Has a question of tty's wait by wait, and not by reading.
func urTtyWaits(tty urTty, wait func(input int) error) {
	if term, ok := tty.(*osTty); ok {
		term.wait = wait
	}
}

// Has the console act on the sequences that a view draws with, which an older one does only where it is asked.
func urTerminalDraws(output int) (restore func()) {
	handle, mode := windows.Handle(output), uint32(0)
	if windows.GetConsoleMode(handle, &mode) != nil || mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 ||
		windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return func() {}
	}
	return func() { _ = windows.SetConsoleMode(handle, mode) }
}

// Shows what is typed at a console, or not.
func setUrTerminalEcho(input int, on bool) error {
	handle, mode := windows.Handle(input), uint32(0)
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return err
	}
	if mode &^= windows.ENABLE_ECHO_INPUT; on {
		mode |= windows.ENABLE_ECHO_INPUT
	}
	return windows.SetConsoleMode(handle, mode)
}

// Retain one terminal reader while still allowing idle editor updates.
func urFileInputReady(input int, remaining time.Duration) (bool, error) {
	state, err := windows.WaitForSingleObject(windows.Handle(input), uint32(max(1, remaining.Milliseconds())))
	return state == windows.WAIT_OBJECT_0, err
}
