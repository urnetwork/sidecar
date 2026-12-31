//go:build darwin || linux

// The terminal on Unix: /dev/tty, with echo turned off through termios while a pass is typed.

package cli

import (
	"bufio"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// /dev/tty, read through one buffer.
type osTty struct {
	file   *os.File
	reader *bufio.Reader
	// a view draws the screen with sequences of its own (urFileSurface), so what it writes goes as it is
	drawn bool
	// waits until there is something to read on the descriptor, or says why nobody waits any more; nil waits by reading.
	// ur bash gives it to a question of a command, which ends with that command
	wait func(input int) error
}

// Opens /dev/tty, which fails with no controlling terminal: never a fallback to stdin.
func openOsTty() (urTty, error) {
	file, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &osTty{file: file, reader: bufio.NewReader(file)}, nil
}

func (self *osTty) Write(p []byte) (int, error) {
	return writeUrTerminal(self.file, p, self.drawn)
}

// Asked and typed with ECHO off, the terminal's settings put back after.
func (self *osTty) readSecretLine(prompt string) ([]byte, error) {
	fd := int(self.file.Fd())
	termios, err := unix.IoctlGetTermios(fd, ttyGetTermios)
	if err != nil {
		return nil, err
	}
	quiet := *termios
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ttySetTermios, &quiet); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, ttySetTermios, termios)
	if _, err := io.WriteString(self, prompt); err != nil {
		return nil, err
	}
	return awaitTtyLine(self.reader, self.waits())
}

func (self *osTty) waits() func() error {
	if self.wait == nil {
		return nil
	}
	return func() error { return self.wait(int(self.file.Fd())) }
}

func (self *osTty) readLine() (string, error) {
	line, err := awaitTtyLine(self.reader, self.waits())
	return string(line), err
}

func (self *osTty) Close() error {
	return self.file.Close()
}

// Whether file is a terminal: termios answers only for one.
func isTerminal(file *os.File) bool {
	_, err := unix.IoctlGetTermios(int(file.Fd()), ttyGetTermios)
	return err == nil
}
