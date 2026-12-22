//go:build darwin || linux

package main

import (
	"bufio"
	"io"
	"strings"
	"testing"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// A hidden question is asked only once echo is off, so what a person types or pastes the moment it shows is never
// displayed (HUMAN-4). The question is longer than any terminal holds, so its first byte is read while the rest is
// still being written, which fixes the order the two happened in.
func TestOsTtyAsksASecretWithEchoOff(t *testing.T) {
	const value = "synthetic typed value"
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	echoes := func() bool {
		termios, err := unix.IoctlGetTermios(int(slave.Fd()), ttyGetTermios)
		if err != nil {
			t.Fatal(err)
		}
		return termios.Lflag&unix.ECHO != 0
	}
	if !echoes() {
		t.Fatal("a new terminal does not echo, so this shows nothing")
	}
	type answer struct {
		line []byte
		err  error
	}
	answers := make(chan answer, 1)
	prompt := strings.Repeat("A question? ", 64*1024)
	go func() {
		tty := &osTty{file: slave, reader: bufio.NewReader(slave)}
		line, err := tty.readSecretLine(prompt)
		io.WriteString(tty, "asked")
		answers <- answer{line: line, err: err}
	}()
	shown := make([]byte, 1)
	if _, err := io.ReadFull(master, shown); err != nil {
		t.Fatal(err)
	}
	if echoes() {
		t.Error("the question showed while the terminal still echoed what is typed")
	}
	if _, err := io.WriteString(master, value+"\n"); err != nil {
		t.Fatal(err)
	}
	rest := make([]byte, len(prompt)-len(shown)+len("asked"))
	if _, err := io.ReadFull(master, rest); err != nil {
		t.Fatal(err)
	}
	if got := string(shown) + string(rest); got != prompt+"asked" {
		t.Errorf("the terminal showed %q after the question", strings.TrimPrefix(got, prompt))
	}
	if read := <-answers; read.err != nil || string(read.line) != value {
		t.Errorf("read %q: %v", read.line, read.err)
	}
	if !echoes() {
		t.Error("the terminal's echo was not put back")
	}
}
