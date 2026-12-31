// Lays out native console frames from supplied Harness events and view state.

package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
	"golang.org/x/text/width"
)

// The available session and draft presentation. A cursor is a count of runes before it.
type urHarnessConsoleFrame struct {
	picker          *urHarnessConsolePicker
	review          *urHarnessPrivateReview
	privateStart    int
	privateText     string
	privateMask     string
	redactions      *sidecar.RedactionList
	withholdHistory bool
	sessionName     string
	contextShare    string
	draft           string
	draftCursor     int
	hint            string
	focusedPill     string
	needsYouCount   int
	threadShown     bool
	threads         urHarnessLeftOpen
	threadHint      string
	// The line above the pills while a network needs a newer version, "" for none (cmd_newer_version.go).
	newerVersion string
	running      bool
	// What a run without a plan did so far, "" for nothing yet.
	counts string
}

// An update from the view or input owner for this viewport.
type urHarnessConsoleUpdate struct {
	frame  *urHarnessConsoleFrame
	event  *sidecar.HarnessEvent
	paste  *string
	intent urHarnessConsoleIntent // The input owner has applied the current gesture.
}

// Applies a paste as literal draft text with its line breaks.
func (self *urHarnessConsoleFrame) insertPaste(text string) {
	draft := []rune(self.draft)
	cursor := min(max(self.draftCursor, 0), len(draft))
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	paste := []rune(sidecar.HarnessSanitize(text))
	self.draft = string(slices.Insert(draft, cursor, paste...))
	self.draftCursor = cursor + len(paste)
}

// The recent printable output for redraws. Its fixed capacity belongs to this viewport.
// Reads of earlier session pages use the session source.
type urHarnessConsoleTranscript struct {
	data      []byte
	discarded int64 // Printable bytes dropped before data.
}

// Accepts output bytes and retains their bounded suffix.
func (self *urHarnessConsoleTranscript) Write(data []byte) (int, error) {
	// Take the bounded suffix before converting the input to a string.
	start := max(0, len(data)-cap(self.data))
	self.discarded += int64(start)
	_, err := self.WriteString(string(data[start:]))
	return len(data), err
}

// Stores the newest bytes of a printable line directly from the renderer.
func (self *urHarnessConsoleTranscript) WriteString(text string) (int, error) {
	take := min(len(text), cap(self.data))
	self.discarded += int64(len(text) - take)
	if discard := len(self.data) + take - cap(self.data); 0 < discard {
		self.data = append(self.data[:0], self.data[discard:]...)
		self.discarded += int64(discard)
	}
	self.data = append(self.data, text[len(text)-take:]...)
	start := 0
	for start < len(self.data) && !utf8.RuneStart(self.data[start]) {
		start++
	}
	if start != 0 {
		self.data = append(self.data[:0], self.data[start:]...)
		self.discarded += int64(start)
	}
	return len(text), nil
}

// Receives fixture state, printable Harness output, page intents and resize notices on the owned surface.
func runUrHarnessConsoleViewport(
	ctx context.Context,
	terminal *urHarnessConsoleTerminal,
	size urHarnessConsoleSize,
	frame urHarnessConsoleFrame,
	updates <-chan urHarnessConsoleUpdate,
) error {
	settings := sidecar.DefaultHarnessSettings()
	// Reserve one bounded tool result's worth of recent printable output for this viewport.
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, settings.OutputByteCount)}
	renderer := sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: settings, Out: transcript})
	resizes := terminal.resizes
	var scrollback urHarnessConsoleScrollback
	var pageDirection int
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if transcript.applyRedactions(frame) {
			scrollback = urHarnessConsoleScrollback{}
			pageDirection = 0
		}
		if size.columns > 0 && size.rows > 0 {
			layout := frame.layoutViewport(size, string(transcript.data), &scrollback, pageDirection)
			if err := terminal.write(layout.screen()); err != nil {
				return err
			}
		}
		pageDirection = 0
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-resizes:
			if !ok {
				resizes = nil
				continue
			}
			var err error
			size, err = terminal.size()
			if err != nil {
				return err
			}
		case update, ok := <-updates:
			if !ok {
				return nil
			}
			if update.frame != nil {
				frame = *update.frame
			}
			if update.event != nil {
				discarded := transcript.discarded
				renderer.Render(ctx, update.event)
				scrollback.discardTextPrefix(transcript.discarded - discarded)
			}
			if update.paste != nil && frame.privateText == "" {
				frame.insertPaste(*update.paste)
			}
			if intent := update.intent; intent.kind == urHarnessIntentScroll && (intent.direction == -1 || intent.direction == 1) {
				pageDirection = intent.direction
			}
		}
	}
}

// Lays out one page from the viewport transcript or follows the ordinary live tail.
func (self urHarnessConsoleFrame) layoutViewport(
	size urHarnessConsoleSize,
	transcript string,
	scrollback *urHarnessConsoleScrollback,
	direction int,
) urHarnessConsoleLayout {
	if self.privateText != "" {
		return self.layoutPrivate(size)
	}
	if self.picker != nil {
		return self.picker.layout(size)
	}
	if !scrollback.reading && direction >= 0 {
		return self.layout(size, transcript)
	}
	layout := self.layoutRegions(size)
	if layout.transcriptRows > 0 {
		document := urHarnessConsoleScrollbackDocument{text: transcript}
		rows := document.rows(size.columns)
		if direction != 0 {
			scrollback.move(rows, layout.transcriptRows, direction)
		}
		scrollback.paint(&layout, rows)
	}
	return layout
}

// Row and cursor coordinates for the raw terminal. Cursor coordinates are one-based.
type urHarnessConsoleLayout struct {
	rows           []string
	transcriptRows int
	cursorRow      int
	cursorColumn   int
	amberRow       int
	amberLabel     string
	amberAges      map[int]string
}

// Paints at absolute cells, since raw mode disables output newline processing.
func (self urHarnessConsoleLayout) screen() string {
	var output strings.Builder
	output.WriteString("\x1b[2J")
	for row, line := range self.rows {
		if line != "" {
			// Add styling only after sanitizing and clipping. The first age is a typed
			// prefix, so a title quoting the age cannot choose which part to color.
			if age := self.amberAges[row]; age != "" {
				if where := strings.Index(line, age); where >= 0 {
					line = line[:where] + "\x1b[38;5;214m" + age + "\x1b[0m" + line[where+len(age):]
				}
			}
			if self.amberLabel != "" && row == self.amberRow {
				if where := strings.LastIndex(line, self.amberLabel); where >= 0 {
					line = line[:where] + "\x1b[38;5;214m" + self.amberLabel + "\x1b[0m" + line[where+len(self.amberLabel):]
				}
			}
			fmt.Fprintf(&output, "\x1b[%d;1H%s", row+1, line)
		}
	}
	fmt.Fprintf(&output, "\x1b[%d;%dH", self.cursorRow, self.cursorColumn)
	return output.String()
}

// Places a visible transcript slice above the measured prompt region.
func (self *urHarnessConsoleLayout) placeTranscript(visible []string) {
	copy(self.rows[self.transcriptRows-len(visible):self.transcriptRows], visible)
}

// Paints the ordinary bounded tail using the console's measured regions.
func (self urHarnessConsoleFrame) layout(size urHarnessConsoleSize, transcript string) urHarnessConsoleLayout {
	if self.picker != nil {
		return self.picker.layout(size)
	}
	result := self.layoutRegions(size)
	if pageRows := result.transcriptRows; pageRows > 0 {
		// Each logical line takes at least one row. Only the last ones can reach this frame.
		lastLines := urHarnessConsoleLastLines(strings.TrimSuffix(transcript, "\n"), pageRows)
		lines := urHarnessConsoleWrap(sidecar.HarnessSanitize(lastLines), size.columns)
		result.placeTranscript(lines[max(0, len(lines)-pageRows):])
	}
	return result
}

// Allocates the three CN1 regions without changing the underlying draft or focus.
func (self urHarnessConsoleFrame) layoutRegions(size urHarnessConsoleSize) urHarnessConsoleLayout {
	result := urHarnessConsoleLayout{
		rows: make([]string, size.rows), cursorRow: 1, cursorColumn: 1,
	}
	hint := sidecar.HarnessSanitizeLine(self.hint)
	if hint == "" && self.threadHint != "" {
		hint = self.threadHint + " · /threads"
	}
	if hint == "" {
		hint = "Esc prompt · Ctrl-C clear · ↓ pills · Ctrl-D leave"
	}
	hintRows := 0
	if size.rows > 2 {
		hintRows = 1
	}
	footer, focusRow, focusColumn := self.footer(max(1, size.columns-1))
	if self.newerVersion != "" {
		lines := urHarnessConsoleWrap(sidecar.HarnessSanitizeLine(self.newerVersion), max(1, size.columns-1))
		footer = slices.Concat(lines, footer)
		if 0 <= focusRow {
			focusRow += len(lines)
		}
	}
	footerLimit := max(0, size.rows-hintRows-1)
	if size.rows >= 4 {
		footerLimit--
	}
	footerHeight := min(footerLimit, len(footer))
	footerFirst := max(0, focusRow-footerHeight+1)
	footerFirst = min(footerFirst, len(footer)-footerHeight)
	footer = footer[footerFirst : footerFirst+footerHeight]

	if command := strings.TrimLeft(self.draft, " \t"); strings.HasPrefix(command, "/redact ") || strings.HasPrefix(command, "/redact\t") {
		self.draft = "/redact ••••"
		self.draftCursor = utf8.RuneCountInString(self.draft)
	}
	draft := []rune(self.draft)
	draftCursor := min(max(self.draftCursor, 0), len(draft))
	promptColumns := size.columns
	if hintRows+footerHeight == 0 {
		promptColumns = max(1, size.columns-1)
	}
	promptText := sidecar.HarnessSanitize("> " + string(draft))
	beforeCursor := sidecar.HarnessSanitize("> " + string(draft[:draftCursor]))
	prompt := urHarnessConsoleWrap(promptText, promptColumns)
	prefix := urHarnessConsoleWrap(beforeCursor, promptColumns)
	promptRow := len(prefix) - 1
	promptColumn := urHarnessConsoleColumns(prefix[promptRow]) + 1
	nextIsNewline := strings.HasPrefix(strings.TrimPrefix(promptText, beforeCursor), "\n")
	if promptColumn > size.columns {
		// A full row has no remaining cell for the insertion cursor.
		promptRow++
		promptColumn = 1
		if promptRow == len(prompt) || nextIsNewline {
			prompt = slices.Insert(prompt, promptRow, "")
		}
	} else if promptRow+1 < len(prompt) && !nextIsNewline && prefix[promptRow] == prompt[promptRow] {
		// The following glyph wrapped, for example a wide glyph with one cell left.
		promptRow++
		promptColumn = 1
	}
	promptHeight := min(len(prompt), size.rows-hintRows-footerHeight)
	promptFirst := min(max(0, promptRow-promptHeight+1), len(prompt)-promptHeight)
	pageRows := size.rows - hintRows - footerHeight - promptHeight
	result.transcriptRows = pageRows

	copy(result.rows[pageRows:], prompt[promptFirst:promptFirst+promptHeight])
	result.cursorRow = pageRows + promptRow - promptFirst + 1
	result.cursorColumn = min(promptColumn, size.columns)
	if hintRows != 0 {
		result.rows[pageRows+promptHeight] = urHarnessConsoleClip(hint, size.columns)
	}
	copy(result.rows[size.rows-footerHeight:], footer)
	if self.threadShown && self.threads.review != nil && self.threads.review.Amber {
		label := urHarnessThreadBadge(self.threads, size.columns-1 < 45)
		for i := size.rows - footerHeight; i < size.rows; i++ {
			if strings.Contains(result.rows[i], label) {
				result.amberRow = i
				result.amberLabel = label
			}
		}
	}
	if footerHeight != 0 && footerFirst <= focusRow && focusRow < footerFirst+footerHeight {
		result.cursorRow = size.rows - footerHeight + focusRow - footerFirst + 1
		result.cursorColumn = focusColumn
	}
	// Leave the bottom-right cell unused so painting cannot scroll the frame.
	last := len(result.rows) - 1
	result.rows[last] = urHarnessConsoleClip(result.rows[last], size.columns-1)
	return result
}

// Takes the last count logical lines, including any empty lines.
func urHarnessConsoleLastLines(text string, count int) string {
	start := len(text)
	for range count {
		start = strings.LastIndexByte(text[:start], '\n')
		if start < 0 {
			return text
		}
	}
	return text[start+1:]
}

// Wraps complete pill labels when they fit and records the focused pill's cell.
func (self urHarnessConsoleFrame) footer(columns int) ([]string, int, int) {
	pills := []string{"Session", "Model", "Harness", "Agents", "Balance"}
	if self.needsYouCount > 0 {
		pills = append(pills, fmt.Sprintf("Needs you %d", self.needsYouCount))
	}
	if self.running {
		pills = append(pills, "Stop")
	}
	threadBadge := ""
	if self.threadShown {
		threadBadge = urHarnessThreadBadge(self.threads, columns < 45)
		pills = append(pills, threadBadge)
	}
	heading := strings.TrimSpace(sidecar.HarnessSanitizeLine(self.sessionName + " " + self.contextShare))
	if self.counts != "" {
		heading = strings.TrimPrefix(heading+" · "+self.counts, " · ")
	}
	rows := []string{}
	line := urHarnessConsoleClip(heading, columns)
	focusRow, focusColumn := -1, 1
	for _, pill := range pills {
		focused := self.focusedPill == pill || self.focusedPill == urHarnessThreadsPill && pill == threadBadge || (self.focusedPill == "Needs you" && strings.HasPrefix(pill, "Needs you "))
		label := "[" + pill + "]"
		if focused {
			label = "<" + pill + ">"
		}
		label = urHarnessConsoleClip(label, columns)
		if line != "" && urHarnessConsoleColumns(line)+1+urHarnessConsoleColumns(label) > columns {
			rows = append(rows, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		if focused {
			focusRow, focusColumn = len(rows), urHarnessConsoleColumns(line)+1
		}
		line += label
	}
	return append(rows, line), focusRow, focusColumn
}

// Measures printable Unicode cells for the console's terminal layout.
func urHarnessConsoleRuneColumns(r rune) int {
	if unicode.IsMark(r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	default:
		return 1
	}
}

// Counts the display columns of one printable line.
func urHarnessConsoleColumns(line string) int {
	columns := 0
	for _, r := range line {
		columns += urHarnessConsoleRuneColumns(r)
	}
	return columns
}

// Keeps whole glyphs and their combining marks within the given cell budget.
func urHarnessConsoleClip(line string, columns int) string {
	var out strings.Builder
	for _, r := range line {
		cells := urHarnessConsoleRuneColumns(r)
		if cells > columns {
			break
		}
		if cells != 0 || out.Len() != 0 {
			out.WriteRune(r)
		}
		columns -= cells
	}
	return out.String()
}

// Wraps printable text while keeping a combining mark beside its base.
func urHarnessConsoleWrap(text string, columns int) []string {
	rows := []string{}
	urHarnessConsoleForEachWrappedRow(text, columns, func(_ int, row string) {
		rows = append(rows, row)
	})
	return rows
}

// Emits wrapped rows with their source starts, including the logical line boundary.
func urHarnessConsoleForEachWrappedRow(text string, columns int, visit func(int, string)) {
	lineStart := 0
	for _, line := range strings.Split(text, "\n") {
		var out strings.Builder
		available := columns
		hasBase := false
		rowStart := lineStart
		for offset, r := range line {
			cells := urHarnessConsoleRuneColumns(r)
			if cells > columns {
				hasBase = false
				continue
			}
			if cells == 0 {
				if hasBase {
					out.WriteRune(r)
				}
				continue
			}
			if cells > available {
				visit(rowStart, out.String())
				out.Reset()
				available = columns
				rowStart = lineStart + offset
			}
			out.WriteRune(r)
			hasBase = true
			available -= cells
		}
		visit(rowStart, out.String())
		lineStart += len(line) + 1
	}
}
