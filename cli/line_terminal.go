// The person's own terminal as a line editor has it (line_editor.go), by the handles of ur's questions and views (tty.go,
// urFileSurface): /dev/tty on Unix and the console on Windows. It gives single keys only while a line is typed. All the
// rest of the time it is as it was found, so that a command, or whatever ends ur, meets an ordinary terminal.
package cli

import (
	"bufio"
	"io"
	"sync"
	"time"

	"golang.org/x/term"
)

type urTtyLineTerminal struct {
	tty           urTty
	reader        *bufio.Reader
	input, output int
	// How the terminal was found, which every restore goes back to, whatever a command did to it.
	found *term.State
	// It draws nothing, as an editor's window that shows a program's output.
	isPlain bool
}

func openUrTtyLineTerminal(tty urTty, isPlain bool) (*urTtyLineTerminal, error) {
	reader, input, output, err := urFileSurface(tty)
	if err != nil {
		return nil, err
	}
	found, err := term.GetState(input)
	if err != nil {
		return nil, err
	}
	return &urTtyLineTerminal{tty: tty, reader: reader, input: input, output: output, found: found, isPlain: isPlain}, nil
}

func (self *urTtyLineTerminal) raw() (restore func(), err error) {
	if self.isPlain {
		return nil, errUrLinePlain
	}
	if _, err := term.MakeRaw(self.input); err != nil {
		return nil, err
	}
	draws := urTerminalDraws(self.output)
	self.write(urConsoleEnablePaste)
	return sync.OnceFunc(func() {
		self.restore()
		draws()
	}), nil
}

// Puts the terminal back as it was found.
func (self *urTtyLineTerminal) restore() {
	if !self.isPlain {
		self.write(urConsoleDisablePaste)
	}
	_ = term.Restore(self.input, self.found)
}

func (self *urTtyLineTerminal) read(data []byte, wait time.Duration) (int, error) {
	if self.reader.Buffered() == 0 {
		if ready, err := urFileInputReady(self.input, wait); err != nil || !ready {
			return 0, err
		}
	}
	return self.reader.Read(data)
}

func (self *urTtyLineTerminal) write(text string) { _, _ = io.WriteString(self.tty, text) }

func (self *urTtyLineTerminal) size() (columns int, rows int) {
	columns, rows, err := term.GetSize(self.output)
	if err != nil {
		return 0, 0
	}
	return columns, rows
}

func (self *urTtyLineTerminal) setEcho(on bool) error { return setUrTerminalEcho(self.input, on) }
