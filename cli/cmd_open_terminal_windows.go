//go:build windows

// Windows' input and display have separate console handles.
package main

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

// Retain one terminal reader while still allowing idle editor updates.
func urFileInputReady(input int, remaining time.Duration) (bool, error) {
	state, err := windows.WaitForSingleObject(windows.Handle(input), uint32(max(1, remaining.Milliseconds())))
	return state == windows.WAIT_OBJECT_0, err
}
