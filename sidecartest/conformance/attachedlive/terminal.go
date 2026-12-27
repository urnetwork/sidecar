//go:build linux

// A program in a terminal of its own, and the person who reads its screen and types.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// How long a person waits for a screen before something counts as broken.
const waitTimeout = 2 * time.Minute

type terminal struct {
	name    string
	command *exec.Cmd
	screen  *os.File
	ended   chan struct{}
	err     error

	stateLock sync.Mutex
	shown     []byte
	changed   time.Time
	// how much of it the person has read
	read int
}

// What a terminal answers by itself when a full-screen program asks it.
var terminalAnswers = []struct{ ask, answer string }{
	{"\x1b[6n", "\x1b[1;1R"},
	{"\x1b[c", "\x1b[?62;22c"},
	{"\x1b]11;?", "\x1b]11;rgb:0000/0000/0000\x1b\\"},
}

func startTerminal(directory string, environment []string, program string, args ...string) (*terminal, error) {
	command := exec.Command(program, args...)
	command.Dir, command.Env = directory, environment
	screen, err := pty.StartWithSize(command, &pty.Winsize{Rows: 50, Cols: 200})
	if err != nil {
		return nil, err
	}
	opened := &terminal{name: strings.Join(append([]string{program[strings.LastIndex(program, "/")+1:]}, args...), " "), command: command,
		screen: screen, ended: make(chan struct{}), changed: time.Now()}
	go func() {
		for buffer := make([]byte, 32<<10); ; {
			n, err := screen.Read(buffer)
			opened.stateLock.Lock()
			opened.shown, opened.changed = append(opened.shown, buffer[:n]...), time.Now()
			opened.stateLock.Unlock()
			for _, known := range terminalAnswers {
				if strings.Contains(string(buffer[:n]), known.ask) {
					io.WriteString(screen, known.answer)
				}
			}
			if err != nil {
				break
			}
		}
		opened.err = command.Wait()
		close(opened.ended)
	}()
	return opened, nil
}

var (
	terminalTitles  = regexp.MustCompile(`\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)
	terminalForward = regexp.MustCompile(`\x1b\[\d*C`)
	terminalCodes   = regexp.MustCompile(`\x1b[\[(][0-9;?<>=]*[ -/]*[@-~]`)
)

// The words on the screen, without what moves and colours them.
func plain(shown string) string {
	shown = terminalTitles.ReplaceAllString(shown, "")
	shown = terminalForward.ReplaceAllString(shown, " ")
	return strings.ReplaceAll(terminalCodes.ReplaceAllString(shown, ""), "\r\n", "\n")
}

func (self *terminal) unread() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return plain(string(self.shown[self.read:]))
}

// Waits until one of texts shows after what was read before. It gives that text, and what stood before it.
func (self *terminal) await(ctx context.Context, texts ...string) (found string, before string, err error) {
	for end := time.Now().Add(waitTimeout); ; time.Sleep(100 * time.Millisecond) {
		over := false
		select {
		case <-self.ended:
			over = true
		default:
		}
		self.stateLock.Lock()
		for _, text := range texts {
			if at := strings.Index(string(self.shown[self.read:]), text); 0 <= at {
				before = plain(string(self.shown[self.read : self.read+at]))
				self.read += at + len(text)
				self.stateLock.Unlock()
				return text, before, nil
			}
		}
		self.stateLock.Unlock()
		if over || ctx.Err() != nil || !time.Now().Before(end) {
			return "", "", fmt.Errorf("%s waited for %q (ended %v), and shows %s", self.name, texts, over, tail(self.unread(), 1500))
		}
	}
}

// Waits until the screen has stood still for a while.
func (self *terminal) awaitQuiet(ctx context.Context, quiet time.Duration) error {
	for end := time.Now().Add(waitTimeout); ; time.Sleep(100 * time.Millisecond) {
		self.stateLock.Lock()
		still, any := time.Since(self.changed), len(self.shown) != 0
		self.stateLock.Unlock()
		if any && quiet <= still {
			return nil
		}
		select {
		case <-self.ended:
			return fmt.Errorf("%s ended (%v), and shows %s", self.name, self.err, tail(self.unread(), 1500))
		default:
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			return fmt.Errorf("the screen of %s never stands still: %s", self.name, tail(self.unread(), 1500))
		}
	}
}

func (self *terminal) enter(keys string) error {
	_, err := io.WriteString(self.screen, keys)
	return err
}

func (self *terminal) awaitEnd(ctx context.Context) error {
	select {
	case <-self.ended:
		return self.err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(waitTimeout):
		return fmt.Errorf("%s has not ended, and shows %s", self.name, tail(self.unread(), 1500))
	}
}

// Ends the program, and everything that it started in this terminal.
func (self *terminal) close() {
	select {
	case <-self.ended:
	default:
		syscall.Kill(-self.command.Process.Pid, syscall.SIGHUP)
		select {
		case <-self.ended:
		case <-time.After(5 * time.Second):
			syscall.Kill(-self.command.Process.Pid, syscall.SIGKILL)
			<-self.ended
		}
	}
	self.screen.Close()
}

func tail(text string, length int) string {
	text = strings.TrimSpace(text)
	return text[max(0, len(text)-length):]
}

// What a person types once a question shows.
type typed struct {
	question string
	answer   string
	// it may never be asked, as the last one alone
	optional bool
}

var errAsked = errors.New("a question that nobody expected")

// Runs one command in a terminal and answers its questions. It gives all that the command showed.
func answer(ctx context.Context, directory string, environment []string, answers []typed, program string, args ...string) (string, error) {
	opened, err := startTerminal(directory, environment, program, args...)
	if err != nil {
		return "", err
	}
	defer opened.close()
	all := func() string {
		opened.stateLock.Lock()
		defer opened.stateLock.Unlock()
		return plain(string(opened.shown))
	}
	for _, next := range answers {
		if _, _, err := opened.await(ctx, next.question); err != nil {
			if next.optional {
				break
			}
			return all(), err
		}
		if strings.HasPrefix(next.question, "Password") {
			// the terminal must have stopped its echo before a password is typed
			time.Sleep(300 * time.Millisecond)
		}
		if err := opened.enter(next.answer + "\n"); err != nil {
			return all(), err
		}
	}
	if err := opened.awaitEnd(ctx); err != nil {
		return all(), fmt.Errorf("%s: %w: %s", opened.name, err, tail(all(), 1500))
	}
	return all(), nil
}
