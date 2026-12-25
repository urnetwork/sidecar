//go:build darwin || linux

package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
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

// The question a person answers is the one ur asks, whatever the text it quotes holds: a file another member named to
// climb over the line that says it is destroyed for good, and to turn its name around, is shown quoted, with each control
// character spelled out, and any other text shows its plain characters alone.
// A view that draws the screen itself still moves the cursor.
func TestOsTtyTakesNoControlFromWhatAQuestionQuotes(t *testing.T) {
	file, err := os.OpenFile(filepath.Join(t.TempDir(), "terminal"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	tty := &osTty{file: file, reader: bufio.NewReader(strings.NewReader("yes\n"))}
	printUrEvsErasePreview(tty, &urEvsErasePreviewReply{
		Path: "a.txt\x1b[1A\x1b[2Kkept \u202etxt.b\u009b2J\r\x07", Route: "file", VersionCount: 3,
		Holders: []*urEvsEraseHolder{{SidecarId: "one", Name: "Ana\x1b]0;x\x07\tdesk"}},
	})
	cli, _, _ := newTestUrCli("none")
	cli.openTty = func() (urTty, error) {
		// a file of its own on the terminal, as /dev/tty is opened: the question closes what it asked on
		opened, err := os.OpenFile(file.Name(), os.O_WRONLY|os.O_APPEND, 0)
		return &osTty{file: opened, reader: tty.reader}, err
	}
	if yes, err := confirmOnTty(cli, "Erase \x1b[8ma.txt?\nIt is destroyed for good."); err != nil || !yes {
		t.Fatalf("confirmed %t, %v", yes, err)
	}
	shown := func() string {
		data, err := os.ReadFile(file.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	text := shown()
	for _, want := range []string{
		"\"a.txt\\x1b[1A\\x1b[2Kkept \\u202etxt.b\\u009b2J\\r\\a\": the file and its history, 3 version(s), destroyed for good\n", "Ana]0;x\tdesk (one)",
		"Erase [8ma.txt?\nIt is destroyed for good. [y/N] ",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the terminal lacks %q: %q", want, text)
		}
	}
	if strings.ContainsFunc(text, func(r rune) bool { return r != '\n' && r != '\t' && urSearchUnsafeRune(r) }) {
		t.Errorf("the terminal was given a control character: %q", text)
	}

	if _, _, _, err := urFileSurface(tty); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tty, "\x1b[H\x1b[2J"); err != nil {
		t.Fatal(err)
	}
	if drawn := strings.TrimPrefix(shown(), text); drawn != "\x1b[H\x1b[2J" {
		t.Errorf("a view that draws the screen wrote %q", drawn)
	}
}
