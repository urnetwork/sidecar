//go:build unix

package computer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/creack/pty"
)

// The words a test waits for never came: the program ended, or the test's time did.
var ErrNotShown = errors.New("computer: the terminal never showed the words")

// A person at a terminal with a program: what it shows, and what they type.
type Terminal struct {
	*Process
	person *os.File

	stateLock sync.Mutex
	screen    strings.Builder
	// What Expect has already found ends here.
	seen int
	// Where the screen has been read for a program's requests to the terminal.
	asked int
	// Closed and made again at each piece of output, and closed for good at its end.
	changed chan struct{}
	closed  bool
}

// How large a terminal is.
const (
	terminalLines   = 24
	terminalColumns = 80
)

// Starts a program at a terminal of its own.
func (self *Computer) OpenTerminal(command *Command) (*Terminal, error) {
	if command == nil || command.Terminal != nil || command.Stdin != nil {
		return nil, fmt.Errorf("%w: a terminal is a program's whole input", ErrArgs)
	}
	person, program, err := pty.Open()
	if err != nil {
		return nil, err
	}
	defer program.Close()
	if err := pty.Setsize(person, &pty.Winsize{Rows: terminalLines, Cols: terminalColumns}); err != nil {
		person.Close()
		return nil, err
	}
	with := *command
	with.Terminal = program
	process, err := self.Start(&with)
	if err != nil {
		person.Close()
		return nil, err
	}
	terminal := &Terminal{Process: process, person: person, changed: make(chan struct{})}
	go terminal.read()
	return terminal, nil
}

// A program's request for the cursor's place, for which it waits as a terminal answers it.
const cursorRequest = "\x1b[6n"

var terminalCode = regexp.MustCompile("\x1b(?:\\[[0-9;?]*[A-Za-z]|[^\\[])")

// The terminal's answer to a program that has shown shown and asks where the cursor is. A code that moves it is not
// followed.
func cursorPlace(shown string) string {
	line := shown[strings.LastIndex(shown, "\n")+1:]
	line = terminalCode.ReplaceAllString(line[strings.LastIndex(line, "\r")+1:], "")
	return fmt.Sprintf("\x1b[%d;%dR", min(terminalLines, 1+strings.Count(shown, "\n")), 1+utf8.RuneCountInString(line)%terminalColumns)
}

// The answers to what the program asked the terminal since the last time.
func (self *Terminal) answers() string {
	shown, answers := self.screen.String(), ""
	for {
		at := strings.Index(shown[self.asked:], cursorRequest)
		if at < 0 {
			break
		}
		self.asked += at + len(cursorRequest)
		answers += cursorPlace(shown[:self.asked])
	}
	// the start of a request may be all that has come of it
	self.asked = max(self.asked, len(shown)-len(cursorRequest)+1)
	return answers
}

// Keeps what the program shows until every program at the terminal has closed it.
func (self *Terminal) read() {
	piece := make([]byte, 4096)
	for {
		count, err := self.person.Read(piece)
		self.stateLock.Lock()
		self.screen.Write(piece[:count])
		answers := self.answers()
		close(self.changed)
		if err != nil {
			self.closed = true
			self.stateLock.Unlock()
			return
		}
		self.changed = make(chan struct{})
		self.stateLock.Unlock()
		if answers != "" {
			// a program that ended since reads none
			self.person.WriteString(answers)
		}
	}
}

// Everything shown so far, its line ends \n. What was typed is in it where the terminal echoed it.
func (self *Terminal) Screen() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return strings.ReplaceAll(self.screen.String(), "\r\n", "\n")
}

// Waits until the program shows words after those the last Expect found. The error, ErrNotShown, holds the screen.
func (self *Terminal) Expect(ctx context.Context, words string) error {
	for {
		self.stateLock.Lock()
		shown := self.screen.String()[self.seen:]
		at := strings.Index(shown, words)
		changed, closed := self.changed, self.closed
		if 0 <= at {
			self.seen += at + len(words)
		}
		self.stateLock.Unlock()
		if 0 <= at {
			return nil
		}
		if closed {
			return fmt.Errorf("%w: %q before the program ended:\n%s", ErrNotShown, words, self.Screen())
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("%w: %q: %w:\n%s", ErrNotShown, words, context.Cause(ctx), self.Screen())
		}
	}
}

// Types text; a line ends with \n, as the return key's.
func (self *Terminal) Type(text string) error {
	_, err := self.person.WriteString(text)
	return err
}

// Waits for the program to end, and for what it left at the terminal, and answers its exit status with the whole screen
// as its output.
func (self *Terminal) Wait(ctx context.Context) (*Result, error) {
	result, err := self.Process.Wait(ctx)
	if err == nil {
		// what it showed last may still be on its way
		self.settle(ctx)
	}
	result.Stdout = self.Screen()
	return result, err
}

func (self *Terminal) settle(ctx context.Context) {
	for {
		self.stateLock.Lock()
		changed, closed := self.changed, self.closed
		self.stateLock.Unlock()
		if closed {
			return
		}
		select {
		case <-changed:
		case <-self.ended:
			// nothing holds the terminal's program side now, so its end is on its way too
			select {
			case <-changed:
			case <-ctx.Done():
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

// Hangs up: what still runs at the terminal gets a SIGHUP, as when its window closes.
func (self *Terminal) Close() error {
	return self.person.Close()
}
