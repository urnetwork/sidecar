//go:build darwin || linux

// Raw mode belongs only to the controlling terminal's descriptor.
package main

import "bufio"

// Use the existing controlling-terminal buffer.
func urFileSurface(tty urTty) (*bufio.Reader, int, int, error) {
	term, ok := tty.(*osTty)
	if !ok {
		return nil, 0, 0, errUrNoTty
	}
	return term.reader, int(term.file.Fd()), int(term.file.Fd()), nil
}
