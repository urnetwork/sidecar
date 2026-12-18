//go:build windows

// Windows' input and display have separate console handles.
package main

import "bufio"

// Use console handles even when stdin or stdout were redirected.
func urFileSurface(tty urTty) (*bufio.Reader, int, int, error) {
	term, ok := tty.(*osTty)
	if !ok {
		return nil, 0, 0, errUrNoTty
	}
	return term.reader, int(term.in.Fd()), int(term.out.Fd()), nil
}
