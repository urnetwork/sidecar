//go:build windows

// The terminal on Windows: the console, CONIN$ and CONOUT$, with echo turned off through the console mode while a
// pass is typed.

package cli

import (
	"bufio"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// The console, read through one buffer.
type osTty struct {
	in     *os.File
	out    *os.File
	reader *bufio.Reader
	// a view draws the screen with sequences of its own (urFileSurface), so what it writes goes as it is
	drawn bool
	// waits until there is something to read on the descriptor, or says why nobody waits any more; nil waits by reading.
	// ur bash gives it to a question of a command, which ends with that command
	wait func(input int) error
}

// Opens the console, which fails with none attached: never a fallback to stdin.
func openOsTty() (urTty, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		in.Close()
		return nil, err
	}
	return &osTty{in: in, out: out, reader: bufio.NewReader(in)}, nil
}

func (self *osTty) Write(p []byte) (int, error) {
	return writeUrTerminal(self.out, p, self.drawn)
}

// Asked and typed with echo off, the console's mode put back after.
func (self *osTty) readSecretLine(prompt string) ([]byte, error) {
	handle := windows.Handle(self.in.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return nil, err
	}
	quiet := (mode &^ windows.ENABLE_ECHO_INPUT) | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(handle, quiet); err != nil {
		return nil, err
	}
	defer windows.SetConsoleMode(handle, mode)
	if _, err := io.WriteString(self, prompt); err != nil {
		return nil, err
	}
	return awaitTtyLine(self.reader, self.waits())
}

func (self *osTty) waits() func() error {
	if self.wait == nil {
		return nil
	}
	return func() error { return self.wait(int(self.in.Fd())) }
}

func (self *osTty) readLine() (string, error) {
	line, err := awaitTtyLine(self.reader, self.waits())
	return string(line), err
}

func (self *osTty) Close() error {
	self.out.Close()
	return self.in.Close()
}

// Whether file is a console: only a console has a mode.
func isTerminal(file *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(file.Fd()), &mode) == nil
}
