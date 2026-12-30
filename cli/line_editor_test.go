package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// A terminal in memory, at which a test types as a person does: it waits for what the screen shows. The screen does what
// a real one does with the few sequences that a line is drawn with, and says of any other that it knows none.
type testScreen struct {
	stateLock sync.Mutex
	// Closed and made anew with every change.
	changed       chan struct{}
	columns, rows int
	isRaw, isGone bool
	isPlain       bool
	// What was typed, a piece for each read, and whether somebody waits for more.
	typed     []string
	isAwaited bool
	lines     [][]rune
	row, at   int
	mistakes  []string
	// The start of a sequence whose rest is to come.
	begun []byte
	// Each time the terminal gave single keys, and lines again.
	rawCount, restoreCount int
	echoes                 []bool
}

func newTestScreen(columns int, rows int) *testScreen {
	return &testScreen{columns: columns, rows: rows, changed: make(chan struct{}), lines: [][]rune{{}}}
}

func (self *testScreen) changeWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

func (self *testScreen) raw() (restore func(), err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.isPlain {
		return nil, errUrLinePlain
	}
	self.isRaw, self.rawCount = true, self.rawCount+1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.isRaw, self.restoreCount = false, self.restoreCount+1
	}, nil
}

func (self *testScreen) setEcho(on bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.echoes = append(self.echoes, on)
	return nil
}

// Answers at once where nothing was typed, so that whoever reads looks for what else there is without a clock.
func (self *testScreen) read(data []byte, _ time.Duration) (int, error) {
	runtime.Gosched()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.typed) {
		count := copy(data, self.typed[0])
		if self.typed[0] = self.typed[0][count:]; self.typed[0] == "" {
			self.typed = self.typed[1:]
		}
		return count, nil
	}
	if !self.isAwaited {
		self.isAwaited = true
		self.changeWithLock()
	}
	if self.isGone {
		return 0, io.EOF
	}
	return 0, nil
}

func (self *testScreen) size() (columns int, rows int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.columns, self.rows
}

func (self *testScreen) write(text string) { self.Write([]byte(text)) }

func (self *testScreen) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shown := append(self.begun, data...)
	self.begun = nil
	if at := bytes.LastIndexByte(shown, '\x1b'); 0 <= at && !bytes.ContainsFunc(shown[at+1:], func(c rune) bool { return c != '[' && 0x40 <= c }) {
		// one that a terminal of the system's gives in two pieces
		shown, self.begun = shown[:at], bytes.Clone(shown[at:])
	}
	letters := []rune(string(shown))
	for i := 0; i < len(letters); i++ {
		c := letters[i]
		switch {
		case c == '\r':
			self.at = 0
		case c == '\b':
			self.at = max(0, self.at-1)
		case c == '\n':
			if self.row += 1; !self.isRaw {
				self.at = 0
			}
		case c == '\x1b' && i+1 < len(letters) && letters[i+1] == '[':
			end := i + 2
			for end < len(letters) && (letters[end] < 0x40 || 0x7e < letters[end]) {
				end += 1
			}
			self.moveWithLock(string(letters[i+2 : end+1]))
			i = end
		case c < 0x20:
			self.mistakes = append(self.mistakes, "a control character")
		default:
			width := urHarnessConsoleRuneColumns(c)
			if self.columns < self.at+width {
				self.row, self.at = self.row+1, 0
			}
			self.putWithLock(c, width)
		}
		for len(self.lines) <= self.row {
			self.lines = append(self.lines, []rune{})
		}
	}
	self.changeWithLock()
	return len(data), nil
}

// A wide letter has a place of nothing after it, and a mark is left out.
func (self *testScreen) putWithLock(c rune, width int) {
	if width == 0 {
		return
	}
	for len(self.lines) <= self.row {
		self.lines = append(self.lines, []rune{})
	}
	line := self.lines[self.row]
	for len(line) < self.at+width {
		line = append(line, ' ')
	}
	if line[self.at] = c; width == 2 {
		line[self.at+1] = 0
	}
	self.lines[self.row], self.at = line, self.at+width
}

func (self *testScreen) moveWithLock(sequence string) {
	count := 0
	for _, c := range sequence[:len(sequence)-1] {
		if c < '0' || '9' < c {
			count = 0
			break
		}
		count = 10*count + int(c-'0')
	}
	switch {
	case sequence == "J":
		self.lines = self.lines[:self.row+1]
		self.lines[self.row] = self.lines[self.row][:min(self.at, len(self.lines[self.row]))]
	case sequence == "2J":
		self.lines, self.row = [][]rune{{}}, 0
	case sequence == "?2004h" || sequence == "?2004l":
	case sequence == "H":
		self.at = 0
	case strings.HasSuffix(sequence, "A") && 0 < count:
		if self.row -= count; self.row < 0 {
			self.row = 0
			self.mistakes = append(self.mistakes, "went above the screen")
		}
	case strings.HasSuffix(sequence, "C") && 0 < count:
		if self.at += count; self.columns <= self.at {
			self.at = self.columns - 1
			self.mistakes = append(self.mistakes, "went past the last column")
		}
	default:
		self.mistakes = append(self.mistakes, "unknown: "+sequence)
	}
}

func (self *testScreen) textWithLock() string {
	lines := []string{}
	for _, line := range self.lines {
		lines = append(lines, strings.TrimRight(strings.ReplaceAll(string(line), "\x00", ""), " "))
	}
	return strings.Join(lines, "\n")
}

// Presses keys, which come as one piece.
func (self *testScreen) types(keys string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.typed, self.isAwaited = append(self.typed, keys), false
	self.changeWithLock()
}

func (self *testScreen) resize(columns int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.columns = columns
	self.changeWithLock()
}

// Waits until all that was typed is read and the screen ends in a text, without the spaces at its lines' ends.
func (self *testScreen) shows(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(60 * time.Second)
	for {
		self.stateLock.Lock()
		text, changed, isRead := self.textWithLock(), self.changed, self.isAwaited
		self.stateLock.Unlock()
		if isRead && strings.HasSuffix(text, want) {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("the screen doesn't come to %q:\n%s", want, text)
		}
	}
}

func (self *testScreen) text() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.textWithLock()
}

// The keys of a terminal's bytes, however these are cut into pieces.
func TestLineKeysOfBytes(t *testing.T) {
	for _, one := range []struct {
		bytes string
		keys  []urLinePress
	}{
		{bytes: "aé界", keys: []urLinePress{{key: urKeyText, text: "a"}, {key: urKeyText, text: "é"}, {key: urKeyText, text: "界"}}},
		{bytes: "\r\n\r", keys: []urLinePress{{key: urKeyEnter}, {key: urKeyEnter}}},
		{bytes: "\x1b[A\x1bOB\x1b[C\x1b[D\x1b[H\x1b[4~\x1b[3~", keys: []urLinePress{{key: urKeyUp}, {key: urKeyDown}, {key: urKeyRight}, {key: urKeyLeft}, {key: urKeyStart}, {key: urKeyEnd}, {key: urKeyDelete}}},
		{bytes: "\x1b[1;5C\x1bb\x1b\x7f", keys: []urLinePress{{key: urKeyWordRight}, {key: urKeyWordLeft}, {key: urKeyCutWord}}},
		{bytes: "\x03\x04\t\x7f\x01\x05\x15\x0b\x17\x0c", keys: []urLinePress{{key: urKeyInterrupt}, {key: urKeyLeave}, {key: urKeyTab}, {key: urKeyBackspace}, {key: urKeyStart}, {key: urKeyEnd},
			{key: urKeyCutBefore}, {key: urKeyCutAfter}, {key: urKeyCutWord}, {key: urKeyClearScreen}}},
		// nothing in a paste is a key
		{bytes: "\x1b[200~rm x\r\n\x03\x1b[A\ty\r\x1b[201~z", keys: []urLinePress{{key: urKeyPaste, text: "rm x\n[A\ty"}, {key: urKeyText, text: "z"}}},
		// no key of ours, and what would turn a line around
		{bytes: "\x1b[24~\x1b[99;99;99u\x07\x1c\u202e\u009bx", keys: []urLinePress{{key: urKeyText, text: "x"}}},
		{bytes: "\x1b\x1b[A", keys: []urLinePress{{key: urKeyUp}}},
	} {
		whole, pieces, slow := &urLineKeys{pasteByteCount: 100}, &urLineKeys{pasteByteCount: 100}, []urLinePress{}
		for i := range len(one.bytes) {
			slow = append(slow, pieces.take([]byte(one.bytes[i:i+1]))...)
		}
		if quick := whole.take([]byte(one.bytes)); !slices.Equal(quick, one.keys) || !slices.Equal(slow, one.keys) {
			t.Errorf("%q\n  whole %v\nby byte %v\n   want %v", one.bytes, quick, slow, one.keys)
		}
	}
	keys := &urLineKeys{pasteByteCount: 10}
	if got := keys.take([]byte("\x1b[200~" + strings.Repeat("long ", 1000))); len(got) != 0 || 100 < len(keys.pending) {
		t.Errorf("a long paste: %v, %d bytes kept", got, len(keys.pending))
	}
	if got := keys.take([]byte("\x1b[201~a")); !slices.Equal(got, []urLinePress{{key: urKeyText, text: "a"}}) {
		t.Errorf("after a long paste: %v", got)
	}
	keys.take([]byte("\x1b"))
	keys.settle()
	if got := keys.take([]byte("b")); !slices.Equal(got, []urLinePress{{key: urKeyText, text: "b"}}) {
		t.Errorf("after Escape: %v", got)
	}
}

// A line editor at a terminal in memory, whose readLine runs until a test ends it.
type testLine struct {
	*testScreen
	editor     *urLineEditor
	interrupts chan os.Signal
	ended      chan testLineEnd
}

type testLineEnd struct {
	text    string
	outcome urLineOutcome
	err     error
}

func newTestLine(columns int) *testLine {
	line := &testLine{testScreen: newTestScreen(columns, 10), interrupts: make(chan os.Signal, 1), ended: make(chan testLineEnd, 1)}
	line.editor = newUrLineEditor(line.testScreen, defaultUrLineSettings(), line.interrupts)
	return line
}

func (self *testLine) begin(ctx context.Context, prompt string) {
	go func() {
		text, outcome, err := self.editor.readLine(ctx, prompt)
		self.ended <- testLineEnd{text: text, outcome: outcome, err: err}
	}()
}

// Each key changes the line where the cursor is, and the screen shows the line with the cursor in its place.
func TestLineIsEdited(t *testing.T) {
	const left, right, home, end = "\x1b[D", "\x1b[C", "\x01", "\x05"
	for _, one := range []struct {
		columns int
		keys    string
		// The screen, and in it the cursor's row and column.
		shows   string
		row, at int
		text    string
	}{
		{columns: 20, keys: "echo", shows: "$ echo", at: 6, text: "echo"},
		{columns: 20, keys: "eco" + left + "h", shows: "$ echo", at: 5, text: "echo"},
		{columns: 20, keys: "x echo" + home + "\x1b[3~\x1b[3~", shows: "$ echo", at: 2, text: "echo"},
		{columns: 20, keys: "ab cd-ef\x17", shows: "$ ab", at: 5, text: "ab "},
		{columns: 20, keys: "ab cd-ef\x1bbx", shows: "$ ab cd-xef", at: 9, text: "ab cd-xef"},
		{columns: 20, keys: "ab cd" + home + "\x1bf!", shows: "$ ab! cd", at: 5, text: "ab! cd"},
		{columns: 20, keys: "ab cd" + left + left + "\x0b", shows: "$ ab", at: 5, text: "ab "},
		{columns: 20, keys: "ab cd" + left + left + "\x15", shows: "$ cd", at: 2, text: "cd"},
		{columns: 20, keys: "e\u0301x" + left + "\x7f", shows: "$ x", at: 2, text: "x"},
		{columns: 20, keys: "\x7f" + left + left + right + "a", shows: "$ a", at: 3, text: "a"},
		{columns: 20, keys: "ab\x04", shows: "$ ab", at: 4, text: "ab"},
		// rows of the terminal's width
		{columns: 6, keys: "abcd", shows: "$ abcd\n", row: 1, at: 0, text: "abcd"},
		{columns: 6, keys: "abcdef", shows: "$ abcd\nef", row: 1, at: 2, text: "abcdef"},
		{columns: 6, keys: "abcdef" + home + "x", shows: "$ xabc\ndef", at: 3, text: "xabcdef"},
		{columns: 6, keys: "abcdefghijkl" + strings.Repeat("\x7f", 9), shows: "$ abc", at: 5, text: "abc"},
		{columns: 5, keys: "ab界d", shows: "$ ab\n界d", row: 1, at: 3, text: "ab界d"},
		// a paste stands there until Enter
		{columns: 20, keys: "\x1b[200~for i in 1; do\r\n\techo $i\ndone\n\x1b[201~", shows: "$ for i in 1; do\n        echo $i\ndone", row: 2, at: 4, text: "for i in 1; do\n\techo $i\ndone"},
	} {
		line := newTestLine(one.columns)
		line.begin(t.Context(), "$ ")
		line.types(one.keys)
		line.shows(t, one.shows)
		line.stateLock.Lock()
		text, row, at := line.textWithLock(), line.row, line.at
		line.stateLock.Unlock()
		if text != one.shows || row != one.row || at != one.at {
			t.Errorf("%q\nshows %q with the cursor at %d, %d\n want %q at %d, %d", one.keys, text, row, at, one.shows, one.row, one.at)
		}
		line.types("\r")
		if ended := <-line.ended; ended != (testLineEnd{text: one.text, outcome: urLineTyped}) || line.rawCount != 1 || line.restoreCount != 1 || 0 < len(line.mistakes) {
			t.Errorf("%q\nended with %+v, raw %d, restored %d, %v", one.keys, ended, line.rawCount, line.restoreCount, line.mistakes)
		}
	}
}

// How a line ends otherwise. The terminal is given back every time, after a crash too.
func TestLineEnds(t *testing.T) {
	why := errors.New("the shell ends")
	for _, one := range []struct {
		name  string
		act   func(line *testLine, end context.CancelCauseFunc)
		want  testLineEnd
		shows string
	}{
		{name: "Ctrl-C", act: func(line *testLine, _ context.CancelCauseFunc) { line.types("ab\x03") }, want: testLineEnd{outcome: urLineCleared}, shows: "$ ab^C\n"},
		{name: "an interrupt", act: func(line *testLine, _ context.CancelCauseFunc) { line.interrupts <- os.Interrupt }, want: testLineEnd{outcome: urLineCleared}, shows: "$ ^C\n"},
		{name: "Ctrl-D", act: func(line *testLine, _ context.CancelCauseFunc) { line.types("a\x7f\x04") }, want: testLineEnd{outcome: urLineLeft}, shows: "$\n"},
		{name: "its context", act: func(_ *testLine, end context.CancelCauseFunc) { end(why) }, want: testLineEnd{err: why}, shows: "$\n"},
		{name: "a hang-up", act: func(line *testLine, _ context.CancelCauseFunc) {
			line.stateLock.Lock()
			defer line.stateLock.Unlock()
			line.isGone = true
			line.changeWithLock()
		}, want: testLineEnd{outcome: urLineLeft}, shows: "$"},
	} {
		line := newTestLine(20)
		ctx, end := context.WithCancelCause(t.Context())
		line.begin(ctx, "$ ")
		line.shows(t, "$")
		one.act(line, end)
		if ended := <-line.ended; ended != one.want || line.text() != one.shows || line.restoreCount != 1 || line.isRaw {
			t.Errorf("%s: %+v, restored %d times, shows %q", one.name, ended, line.restoreCount, line.text())
		}
		end(nil)
	}
	line := newTestLine(20)
	line.editor.complete = func(context.Context, string) *bash.Completion { panic("it broke") }
	line.types("a\t")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no crash")
			}
		}()
		line.editor.readLine(t.Context(), "$ ")
	}()
	if line.isRaw || line.restoreCount != 1 || line.editor.isPrompting() {
		t.Error("a crash leaves the terminal as it was for keys")
	}
}

// Up and Down go through what was typed, and back to the line that was begun.
func TestLineHistory(t *testing.T) {
	line := newTestLine(40)
	line.editor.settings.HistoryCount = 3
	for _, command := range []string{"gone", "one", "two", "two", " ", "for i in 1\ndo echo $i\ndone"} {
		line.editor.remember(command)
	}
	line.begin(t.Context(), "$ ")
	for _, step := range []struct{ keys, shows string }{
		{keys: "begun", shows: "$ begun"},
		{keys: "\x1b[A", shows: "$ for i in 1\ndo echo $i\ndone"},
		{keys: "\x1b[A", shows: "$ two"},
		{keys: "\x1b[A\x1b[A\x1b[A", shows: "$ one"},
		{keys: "!", shows: "$ one!"},
		{keys: "\x1b[B", shows: "$ two"},
		{keys: "\x1b[B\x1b[B", shows: "$ begun"},
		{keys: "\x1b[B", shows: "$ begun"},
		{keys: "\x1b[A\x1b[A", shows: "$ two"},
	} {
		line.types(step.keys)
		if line.shows(t, step.shows); line.text() != step.shows {
			t.Errorf("%q shows %q, want %q", step.keys, line.text(), step.shows)
		}
	}
	line.types("\r")
	if ended := <-line.ended; ended.text != "two" {
		t.Errorf("ended with %+v", ended)
	}
}

// Tab writes what is sure, and lists the rest.
func TestLineCompletes(t *testing.T) {
	line := newTestLine(20)
	line.editor.complete = func(_ context.Context, before string) *bash.Completion {
		found, word := &bash.Completion{Begin: strings.LastIndexByte(before, ' ') + 1}, before[strings.LastIndexByte(before, ' ')+1:]
		for _, name := range []string{"plan.md", "plans/", `pl\ a`, `pl\&b`, "notes/", "界1", "界2"} {
			if strings.HasPrefix(name, word) {
				ends := " "
				if strings.HasSuffix(name, "/") {
					ends = ""
				}
				found.Choices = append(found.Choices, &bash.CompletionChoice{Text: name, Shown: name, Ends: ends})
			}
		}
		return found
	}
	line.begin(t.Context(), "$ ")
	for _, step := range []struct{ keys, shows string }{
		{keys: "ls no\t", shows: "$ ls notes/"},
		{keys: "x\t", shows: "$ ls notes/x"},
		{keys: "\x15ls pla\t", shows: "$ ls plan\nplan.md  plans/\n$ ls plan"},
		{keys: ".\t", shows: "\n$ ls plan.md"},
		{keys: "|", shows: "\n$ ls plan.md |"},
		// the prefix ends before a \ that would quote what comes next
		{keys: "\x15ls pl\\\t", shows: "\npl\\ a  pl\\&b\n$ ls pl\\"},
		{keys: "\x15ls 界\t", shows: "\n界1  界2\n$ ls 界"},
	} {
		line.types(step.keys)
		line.shows(t, step.shows)
	}
	line.types("\x03")
	<-line.ended
	if 0 < len(line.mistakes) {
		t.Errorf("%v", line.mistakes)
	}
	for _, one := range []struct {
		names    []string
		rowCount int
		rows     []string
	}{
		{names: []string{"a", "b", "c"}, rows: []string{"a  b  c"}},
		{names: []string{"aaaaaaaa", "b", "cc", "d", "e"}, rows: []string{"aaaaaaaa  d", "b         e", "cc"}},
		{names: []string{"aaaaaaaa", "b", "cc", "d", "e", "f", "g"}, rowCount: 2, rows: []string{"aaaaaaaa  cc", "b         d", "and 3 more"}},
		{names: []string{strings.Repeat("x", 30), "\x1b[2Jb"}, rows: []string{strings.Repeat("x", 20), "[2Jb"}},
	} {
		if rows := urLineColumns(one.names, 20, one.rowCount); !slices.Equal(rows, one.rows) {
			t.Errorf("%q\n got %q\nwant %q", one.names, rows, one.rows)
		}
	}
}

// What comes from elsewhere while a line is typed stands above it, and the prompt always begins its line.
func TestLineStandsBelowWhatIsPrinted(t *testing.T) {
	line := newTestLine(10)
	line.editor.print(line, []byte("no end"))
	line.begin(t.Context(), "$ ")
	line.shows(t, "no end\n$")
	line.types("abcdefghijkl")
	line.shows(t, "$ abcdefgh\nijkl")
	line.editor.print(line, []byte("one\ntwo"))
	line.shows(t, "no end\none\ntwo\n$ abcdefgh\nijkl")
	line.types("m")
	line.shows(t, "no end\none\ntwo\n$ abcdefgh\nijklm")
	// a wider terminal
	line.resize(20)
	line.shows(t, "no end\none\ntwo\n$ abcdefghijklm")
	line.types("\r")
	if ended := <-line.ended; ended.text != "abcdefghijklm" || 0 < len(line.mistakes) {
		t.Errorf("%+v, %v", ended, line.mistakes)
	}
}

// A text of more rows than the terminal shows those around the cursor, so that nothing is drawn above them.
func TestLineShowsTheRowsAroundTheCursor(t *testing.T) {
	line := newTestLine(20)
	line.begin(t.Context(), "$ ")
	lines := []string{}
	for i := range 30 {
		lines = append(lines, string(rune('a'+i%26))+"-row")
	}
	line.types("\x1b[200~" + strings.Join(lines, "\n") + "\x1b[201~")
	line.shows(t, "\nd-row")
	if shown := line.text(); shown != strings.Join(lines[20:], "\n") {
		t.Errorf("shows %q", shown)
	}
	line.types("\x01")
	line.shows(t, "\nj-row")
	if shown := line.text(); shown != "$ "+strings.Join(lines[:10], "\n") {
		t.Errorf("shows %q", shown)
	}
	line.types("\r")
	if ended := <-line.ended; ended.text != strings.Join(lines, "\n") || 0 < len(line.mistakes) {
		t.Errorf("%+v, %v", ended, line.mistakes)
	}
}

// A terminal that draws nothing hands over whole lines, and gets no sequence.
func TestLineOnAPlainTerminal(t *testing.T) {
	line := newTestLine(20)
	line.isPlain = true
	line.begin(t.Context(), "$ ")
	line.types("echo x\nmore")
	if ended := <-line.ended; ended != (testLineEnd{text: "echo x", outcome: urLineTyped}) || line.text() != "$" || 0 < len(line.mistakes) {
		t.Errorf("%+v, shows %q, %v", ended, line.text(), line.mistakes)
	}
	line.begin(t.Context(), "> ")
	line.shows(t, ">")
	line.interrupts <- os.Interrupt
	if ended := <-line.ended; ended != (testLineEnd{outcome: urLineCleared}) {
		t.Errorf("%+v", ended)
	}
}
