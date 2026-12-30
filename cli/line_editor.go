// A line of text typed at a prompt of ur's own, as ur bash has one (cmd_bash_shell.go): the text can be changed anywhere,
// Up and Down go through what was typed before, and Tab completes a word. Each key does one thing. The terminal is an
// interface, so that a test types and reads the screen without one (line_terminal.go is the real one).
//
//	keys     line_keys.go makes them of the terminal's bytes
//	drawing  the prompt and the text in rows of the terminal's width, drawn again from their first row after each key. A
//	         text with more rows than the terminal shows those around the cursor
//	output   what comes from elsewhere while a line is typed is written above it (print)
//	signals  the terminal is as it was before by the time readLine returns, or panics
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/urnetwork/sidecar/bash"
)

type urLineSettings struct {
	// How often a line that nobody types at looks for a signal, another width of the terminal, and an end.
	LookInterval time.Duration
	// How long Tab may ask for names.
	CompleteTimeout time.Duration
	// How many rows of names Tab lists.
	ChoiceRowCount int
	// How many typed commands are kept.
	HistoryCount int
	// The most a paste may hold, in bytes.
	PasteByteCount int
}

func defaultUrLineSettings() *urLineSettings {
	return &urLineSettings{LookInterval: 100 * time.Millisecond, CompleteTimeout: 3 * time.Second, ChoiceRowCount: 12, HistoryCount: 1000, PasteByteCount: 1024 * 1024}
}

// Where lines are typed and shown.
type urLineTerminal interface {
	// Gives each key as it is pressed, and shows none, until restore is called. errUrLinePlain is a terminal that can't:
	// it hands over whole lines, which it shows itself.
	raw() (restore func(), err error)
	// Reads what was typed, waiting for so long. Nothing with no error is nothing typed. io.EOF is the end of the input,
	// which on a terminal that hands over lines another may follow.
	read(data []byte, wait time.Duration) (int, error)
	write(text string)
	size() (columns int, rows int)
}

var errUrLinePlain = errors.New("this terminal has no keys to read one by one")

// How a line ended.
type urLineOutcome int

const (
	urLineTyped urLineOutcome = iota + 1
	// Ctrl-C: the text is let go of.
	urLineCleared
	// Ctrl-D on an empty line, or the end of the input.
	urLineLeft
)

// Not safe for concurrent use, but for print and isPrompting.
type urLineEditor struct {
	settings *urLineSettings
	terminal urLineTerminal
	// An interrupt that comes as a signal and as no key.
	interrupts <-chan os.Signal
	// What the word before the cursor may become, nil for nothing.
	complete func(ctx context.Context, before string) *bash.Completion
	keys     *urLineKeys
	history  []string

	// Held over each drawing, which print does from other goroutines.
	stateLock sync.Mutex
	// A prompt stands on the terminal, and is drawn here, but for a plain terminal's.
	isOpen, isDrawn bool
	prompt          string
	text            []rune
	cursor          int
	// What is on the terminal: how wide each row is up to the cursor's, and the cursor's column.
	drawnWidths  []int
	drawnColumn  int
	drawnColumns int
	// The terminal's cursor stands behind text that didn't end its line.
	isMidLine bool
	// Keys that came with a line's end, for the next prompt or the command that reads them first.
	presses []urLinePress
}

func newUrLineEditor(terminal urLineTerminal, settings *urLineSettings, interrupts <-chan os.Signal) *urLineEditor {
	return &urLineEditor{settings: settings, terminal: terminal, interrupts: interrupts, keys: &urLineKeys{pasteByteCount: settings.PasteByteCount}}
}

// Keeps a command for Up, unless it is empty or the one before.
func (self *urLineEditor) remember(command string) {
	if strings.TrimSpace(command) == "" || 0 < len(self.history) && self.history[len(self.history)-1] == command {
		return
	}
	self.history = append(self.history, command)
	if over := len(self.history) - self.settings.HistoryCount; 0 < over {
		self.history = slices.Delete(self.history, 0, over)
	}
}

// Whether a prompt waits for a line, so that nobody else may ask at the terminal.
func (self *urLineEditor) isPrompting() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isOpen
}

// Reads one line after a prompt. An error is ctx's cause, or why the terminal can't be read.
func (self *urLineEditor) readLine(ctx context.Context, prompt string) (text string, outcome urLineOutcome, err error) {
	restore, err := self.terminal.raw()
	isPlain := errors.Is(err, errUrLinePlain)
	if err != nil && !isPlain {
		return "", 0, err
	}
	if !isPlain {
		defer restore()
	}
	self.open(prompt, !isPlain)
	defer self.close()
	if isPlain {
		return self.readPlain(ctx)
	}
	recalled, typed := len(self.history), ""
	data := make([]byte, 4*1024)
	for {
		for 0 < len(self.presses) {
			press := self.presses[0]
			self.presses = self.presses[1:]
			switch press.key {
			case urKeyEnter:
				self.end("")
				return string(self.text), urLineTyped, nil
			case urKeyInterrupt:
				self.end("^C")
				return "", urLineCleared, nil
			case urKeyLeave:
				if len(self.text) == 0 {
					self.end("")
					return "", urLineLeft, nil
				}
			case urKeyUp, urKeyDown:
				to := recalled - 1
				if press.key == urKeyDown {
					to = recalled + 1
				}
				if to < 0 || len(self.history) < to {
					continue
				}
				if recalled == len(self.history) {
					typed = string(self.text)
				}
				recalled = to
				shown := typed
				if recalled < len(self.history) {
					shown = self.history[recalled]
				}
				self.change(func() { self.text = []rune(shown); self.cursor = len(self.text) })
			case urKeyTab:
				self.completeWord(ctx)
			default:
				self.change(func() { self.press(press) })
			}
		}
		if err := ctx.Err(); err != nil {
			self.end("")
			return "", 0, context.Cause(ctx)
		}
		select {
		case <-self.interrupts:
			self.presses = append(self.presses, urLinePress{key: urKeyInterrupt})
			continue
		default:
		}
		count, err := self.terminal.read(data, self.settings.LookInterval)
		switch {
		case 0 < count:
			self.presses = append(self.presses, self.keys.take(data[:count])...)
		case errors.Is(err, io.EOF):
			// the terminal is gone
			return "", urLineLeft, nil
		case err != nil:
			self.end("")
			return "", 0, err
		default:
			self.keys.settle()
			self.refit()
		}
	}
}

// Reads a line that the terminal shows and changes itself.
func (self *urLineEditor) readPlain(ctx context.Context) (text string, outcome urLineOutcome, err error) {
	line, one := []byte{}, make([]byte, 1)
	for {
		if ctx.Err() != nil {
			return "", 0, context.Cause(ctx)
		}
		select {
		case <-self.interrupts:
			self.terminal.write("\n")
			return "", urLineCleared, nil
		default:
		}
		count, err := self.terminal.read(one, self.settings.LookInterval)
		switch {
		case count == 1 && one[0] == '\n':
			return urTerminalText(string(line)), urLineTyped, nil
		case count == 1:
			if line = append(line, one[0]); self.settings.PasteByteCount < len(line) {
				return "", 0, errors.New("the line is too long")
			}
		case errors.Is(err, io.EOF) && len(line) == 0:
			return "", urLineLeft, nil
		case err != nil && !errors.Is(err, io.EOF):
			return "", 0, err
		}
	}
}

func (self *urLineEditor) open(prompt string, isDrawn bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isOpen, self.isDrawn = true, isDrawn
	self.prompt, self.text, self.cursor = prompt, nil, 0
	self.drawnWidths, self.drawnColumn = nil, 0
	if self.isMidLine {
		self.isMidLine = false
		self.terminal.write("\r\n")
	}
	if isDrawn {
		self.draw("")
	} else {
		self.terminal.write(prompt)
	}
}

func (self *urLineEditor) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isOpen, self.isDrawn = false, false
}

// What was typed while no line was read, as text: it belongs to the command that reads it.
func (self *urLineEditor) typedAhead() []byte {
	text := []byte{}
	for _, press := range self.presses {
		switch press.key {
		case urKeyText, urKeyPaste:
			text = append(text, press.text...)
		case urKeyTab:
			text = append(text, '\t')
		case urKeyEnter:
			text = append(text, '\n')
		}
	}
	self.presses = nil
	return text
}

// Changes what is typed and shows it.
func (self *urLineEditor) change(act func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	act()
	self.draw("")
}

// The line is done: the cursor goes below it.
func (self *urLineEditor) end(mark string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.cursor = len(self.text)
	self.draw(mark + "\r\n")
	self.isDrawn = false
}

// Draws again where the terminal has another width.
func (self *urLineEditor) refit() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if columns, _ := self.columns(); self.isDrawn && columns != self.drawnColumns {
		self.draw("")
	}
}

func (self *urLineEditor) columns() (columns int, rows int) {
	columns, rows = self.terminal.size()
	if columns <= 0 || rows <= 0 {
		return 80, 24
	}
	return max(2, columns), rows
}

// Applies a key that changes the text or moves in it.
func (self *urLineEditor) press(press urLinePress) {
	insert := func(text []rune) {
		self.text = slices.Insert(self.text, self.cursor, text...)
		self.cursor += len(text)
	}
	cut := func(begin int, end int) {
		self.text, self.cursor = slices.Delete(self.text, begin, end), begin
	}
	switch press.key {
	case urKeyText, urKeyPaste:
		insert([]rune(press.text))
	case urKeyBackspace:
		cut(self.before(), self.cursor)
	case urKeyDelete:
		if self.cursor < len(self.text) {
			cut(self.cursor, self.after())
		}
	case urKeyLeft:
		self.cursor = self.before()
	case urKeyRight:
		self.cursor = self.after()
	case urKeyWordLeft:
		self.cursor = self.wordBefore(isUrLineWordRune)
	case urKeyWordRight:
		for self.cursor < len(self.text) && !isUrLineWordRune(self.text[self.cursor]) {
			self.cursor += 1
		}
		for self.cursor < len(self.text) && isUrLineWordRune(self.text[self.cursor]) {
			self.cursor += 1
		}
	case urKeyStart:
		self.cursor = 0
	case urKeyEnd:
		self.cursor = len(self.text)
	case urKeyCutWord:
		cut(self.wordBefore(func(c rune) bool { return !unicode.IsSpace(c) }), self.cursor)
	case urKeyCutBefore:
		cut(0, self.cursor)
	case urKeyCutAfter:
		cut(self.cursor, len(self.text))
	case urKeyClearScreen:
		self.clearScreen()
	}
}

func isUrLineWordRune(c rune) bool {
	return unicode.IsLetter(c) || unicode.IsDigit(c) || unicode.IsMark(c)
}

// The place of the character before the cursor, with the marks on it, and of the one after.
func (self *urLineEditor) before() int {
	at := max(0, self.cursor-1)
	for 0 < at && isUrLineMark(self.text[at]) {
		at -= 1
	}
	return at
}

func (self *urLineEditor) after() int {
	at := min(len(self.text), self.cursor+1)
	for at < len(self.text) && isUrLineMark(self.text[at]) {
		at += 1
	}
	return at
}

func isUrLineMark(c rune) bool { return c != '\n' && c != '\t' && urHarnessConsoleRuneColumns(c) == 0 }

func (self *urLineEditor) wordBefore(isWord func(c rune) bool) int {
	at := self.cursor
	for 0 < at && !isWord(self.text[at-1]) {
		at -= 1
	}
	for 0 < at && isWord(self.text[at-1]) {
		at -= 1
	}
	return at
}

func (self *urLineEditor) clearScreen() {
	self.terminal.write("\x1b[H\x1b[2J")
	self.drawnWidths, self.drawnColumn = nil, 0
}

// Sets a prompt and a text out in rows of a width, and says where the cursor stands among them.
func layoutUrLine(prompt string, text []rune, cursor int, columns int) (rows []string, cursorRow int, cursorColumn int) {
	row, column := strings.Builder{}, 0
	next := func() {
		rows = append(rows, row.String())
		row.Reset()
		column = 0
	}
	put := func(c rune) {
		width := urHarnessConsoleRuneColumns(c)
		if columns < column+width {
			next()
		}
		row.WriteRune(c)
		column += width
	}
	for _, c := range prompt {
		put(c)
	}
	for i, c := range text {
		if i == cursor {
			if column == columns {
				next()
			}
			cursorRow, cursorColumn = len(rows), column
		}
		switch c {
		case '\n':
			next()
		case '\t':
			for put(' '); column%8 != 0 && column < columns; {
				put(' ')
			}
		default:
			put(c)
		}
	}
	if len(text) <= cursor {
		if column == columns {
			next()
		}
		cursorRow, cursorColumn = len(rows), column
	}
	return append(rows, row.String()), cursorRow, cursorColumn
}

// Goes back to the first row that is drawn, and clears from there on.
func (self *urLineEditor) erased() string {
	up := 0
	if columns, _ := self.columns(); 0 < len(self.drawnWidths) {
		// a terminal that became narrower broke the rows itself
		for _, width := range self.drawnWidths[:len(self.drawnWidths)-1] {
			up += 1 + max(0, width-1)/columns
		}
		up += self.drawnColumn / columns
	}
	text := "\r"
	if 0 < up {
		text += urLineMove(up, 'A')
	}
	return text + "\x1b[J"
}

func urLineMove(count int, direction byte) string {
	return "\x1b[" + strconv.Itoa(count) + string(direction)
}

// Draws the prompt and the text over what was drawn, with what follows the text, "" for nothing.
func (self *urLineEditor) draw(after string) {
	columns, height := self.columns()
	rows, cursorRow, cursorColumn := layoutUrLine(self.prompt, self.text, self.cursor, columns)
	if over := len(rows) - height; 0 < over {
		// the last rows, or those that end with the cursor's
		begin := min(over, max(0, cursorRow-height+1))
		rows, cursorRow = rows[begin:begin+height], cursorRow-begin
	}
	out := self.erased() + strings.Join(rows, "\r\n")
	if after == "" {
		if below := len(rows) - 1 - cursorRow; 0 < below {
			out += urLineMove(below, 'A')
		}
		out += "\r"
		if 0 < cursorColumn {
			out += urLineMove(cursorColumn, 'C')
		}
	}
	self.terminal.write(out + after)
	self.drawnWidths, self.drawnColumn, self.drawnColumns = nil, cursorColumn, columns
	if after != "" {
		self.drawnColumn = 0
		return
	}
	for _, row := range rows[:cursorRow+1] {
		self.drawnWidths = append(self.drawnWidths, urHarnessConsoleColumns(row))
	}
}

// Writes what somebody else has for the terminal. Where a line is typed, it goes above it.
func (self *urLineEditor) print(writer io.Writer, data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(data) == 0 {
		return 0, nil
	}
	if !self.isDrawn {
		self.isMidLine = data[len(data)-1] != '\n'
		return writer.Write(data)
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n", "\r\n")
	if !strings.HasSuffix(text, "\n") {
		text += "\r\n"
	}
	_, err := io.WriteString(writer, self.erased()+text)
	self.drawnWidths, self.drawnColumn = nil, 0
	self.draw("")
	return len(data), err
}

// Goes on below what the terminal shows by itself, as a ^C.
func (self *urLineEditor) nextLine() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isMidLine = false
	self.terminal.write("\r\n")
}

// Completes the word before the cursor as far as it is one, and lists what it may be where that is several.
func (self *urLineEditor) completeWord(ctx context.Context) {
	if self.complete == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.CompleteTimeout)
	defer cancel()
	before := string(self.text[:self.cursor])
	found := self.complete(ctx, before)
	if found == nil || len(found.Choices) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	word, become := []rune(before[found.Begin:]), []rune(found.Choices[0].Text)
	for _, choice := range found.Choices[1:] {
		same := 0
		for text := []rune(choice.Text); same < len(text) && same < len(become) && text[same] == become[same]; {
			same += 1
		}
		become = become[:same]
	}
	if len(found.Choices) == 1 {
		become = append(become, []rune(found.Choices[0].Ends)...)
	} else {
		// a \ alone would quote what comes next
		marks := 0
		for marks < len(become) && become[len(become)-1-marks] == '\\' {
			marks += 1
		}
		become = become[:len(become)-marks%2]
	}
	if len(found.Choices) == 1 || len(word) < len(become) {
		begin := self.cursor - len(word)
		self.text = slices.Replace(self.text, begin, self.cursor, become...)
		self.cursor = begin + len(become)
	}
	if 1 < len(found.Choices) {
		names := []string{}
		for _, choice := range found.Choices {
			names = append(names, choice.Shown)
		}
		cursor := self.cursor
		self.cursor = len(self.text)
		self.draw("\r\n")
		columns, _ := self.columns()
		self.terminal.write(strings.Join(urLineColumns(names, columns, self.settings.ChoiceRowCount), "\r\n") + "\r\n")
		self.cursor = cursor
	}
	self.draw("")
}

// Sets names out in columns down a page of so many rows, 0 for as many as there are. What has no room is counted.
func urLineColumns(names []string, columns int, rowCount int) []string {
	names = slices.Clone(names)
	widest := 0
	for i, name := range names {
		names[i] = urHarnessConsoleClip(urTerminalText(name), columns)
		widest = max(widest, urHarnessConsoleColumns(names[i]))
	}
	across := max(1, (columns+2)/(widest+2))
	height := (len(names) + across - 1) / across
	more := 0
	if 0 < rowCount && rowCount < height {
		height = rowCount
		more = len(names) - height*across
		names = names[:height*across]
	}
	rows := make([]string, height)
	for i, name := range names {
		if row := i % height; i < height {
			rows[row] = name
		} else {
			before := names[i-height]
			rows[row] += strings.Repeat(" ", widest+2-urHarnessConsoleColumns(before)) + name
		}
	}
	if 0 < more {
		rows = append(rows, fmt.Sprintf("and %d more", more))
	}
	return rows
}
