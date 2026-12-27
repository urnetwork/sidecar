package filedoc

// markdown.go -- a Markdown text as a page. It holds no copy to save: a change is an edit of the text, which the editor
// makes in its own buffer, so what isn't changed stays as it was written, down to its signs and spaces.

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// The longest text that is shown as a page. A longer one is shown as it is written.
const markdownByteCount = 1024 * 1024

// Text in place of the bytes from Start up to End.
type TextEdit struct {
	Start int
	End   int
	Text  string
}

// What one reading of the text gave.
type markdownReading struct {
	text        string
	blocks      []*markdownBlock
	definitions map[string]string
}

// An empty paragraph, which Markdown has no way to write: it is in the page until something stands in it.
type markdownPending struct {
	id int64
	// the row that it stands after, 0 for the first place
	afterId int64
}

type Markdown struct {
	limits   *Limits
	reading  *markdownReading
	rows     []*PageRow
	nextId   int64
	revision int64
	pending  *markdownPending
	focusId  int64
	focusAt  int
	// the styles that the next letter at a place gets, for a style switched on where nothing is selected
	typing *typingStyles
	// spaces at the edge of a text, which Markdown doesn't hold: they are on the page until something is written after them
	edges *markdownEdges
}

type markdownEdges struct {
	place place
	left  string
	right string
}

type typingStyles struct {
	place  place
	at     int
	styles map[string]bool
}

// The page of a text. An error says that it is too long for one.
func NewMarkdown(text string, limits *Limits) (_ *Markdown, err error) {
	defer mend(&err)
	page := &Markdown{limits: limits}
	if err := page.Read(text); err != nil {
		return nil, err
	}
	return page, nil
}

func (self *Markdown) Rows() []*PageRow { return self.rows }

func (self *Markdown) Focus() (int64, int) { return self.focusId, self.focusAt }

// Takes a text that something else changed: typing in the text itself, undo, a merge.
func (self *Markdown) Read(text string) error {
	if self.reading != nil && self.reading.text == text {
		return nil
	}
	reading, err := self.read(text)
	if err != nil {
		return err
	}
	self.pending, self.typing, self.edges, self.focusId, self.focusAt = nil, nil, nil, 0, 0
	self.take(reading)
	return nil
}

func (self *Markdown) read(text string) (*markdownReading, error) {
	if len(text) > markdownByteCount {
		return nil, openError(ReadOnlyTooLarge)
	}
	parser := parseMarkdown(text, self.limits.RowCount)
	if parser.isFull {
		return nil, openError(ReadOnlyTooLarge)
	}
	reading := &markdownReading{text: text, blocks: parser.blocks, definitions: parser.definitions}
	before := self.reading
	first, last := 0, 0
	for _, block := range reading.blocks {
		row := block.row
		block.key = row.Kind + "\x00" + block.outer + "\x00" + block.sign + "\x00" + formatInt(row.Indent) + "\x00" + row.Label + "\x00" + text[block.start:block.end]
	}
	if before != nil && maps.Equal(before.definitions, reading.definitions) {
		for first < min(len(before.blocks), len(reading.blocks)) && before.blocks[first].key == reading.blocks[first].key {
			first += 1
		}
		for last < min(len(before.blocks), len(reading.blocks))-first && before.blocks[len(before.blocks)-1-last].key == reading.blocks[len(reading.blocks)-1-last].key {
			last += 1
		}
	}
	cells := 0
	for i, block := range reading.blocks {
		var same *markdownBlock
		if i < first {
			same = before.blocks[i]
		} else if fromEnd := len(reading.blocks) - i; fromEnd <= last {
			same = before.blocks[len(before.blocks)-fromEnd]
		}
		if same != nil {
			held := *same
			held.start, held.end = block.start, block.end
			reading.blocks[i] = &held
			continue
		}
		cells += self.fill(block, reading)
		if cells > self.limits.CellCount {
			return nil, openError(ReadOnlyTooLarge)
		}
	}
	return reading, nil
}

// Reads the text of a row, and answers how many cells it has.
func (self *Markdown) fill(block *markdownBlock, reading *markdownReading) int {
	row := block.row
	switch row.Kind {
	case RowCode, RowSource:
		block.inline = exactInline(block.source(reading.text))
		row.Text = block.inline.text
	case RowTable:
		count := 0
		for _, line := range block.cells {
			cells := make([]PageCell, len(line))
			for i := range line {
				line[i].inline = readMarkdownInline(reading.text[block.start+line[i].start:block.start+line[i].end], reading.definitions)
				cells[i] = PageCell{Text: line[i].inline.text, Marks: line[i].inline.marks, ColumnCount: 1, CanEdit: true}
			}
			row.Cells = append(row.Cells, cells)
			count += len(cells)
		}
		return count
	case RowLine:
	default:
		block.inline = readMarkdownInline(block.source(reading.text), reading.definitions)
		row.Text, row.Marks = block.inline.text, block.inline.marks
		if row.Text == Object && row.Kind == RowText && len(row.Marks) > 0 {
			target := ""
			for _, one := range row.Marks {
				if one.Kind == MarkPicture {
					target = one.Target
				}
			}
			row.Kind, row.Text, row.Marks, row.CanEdit = RowPicture, "", nil, false
			row.Target, row.Words = target, unescapeMarkdown(block.inline.words[target])
		}
	}
	return 0
}

// A text that is shown byte for byte.
func exactInline(text string) *markdownInline {
	inline := &markdownInline{styled: styled{text: text}, shownAt: make([]int, len(text)+1)}
	for i := range inline.shownAt {
		inline.shownAt[i] = i
	}
	if text != "" {
		inline.pieces = []markdownPiece{{shownEnd: len(text), sourceEnd: len(text), isExact: true}}
	}
	return inline
}

// Makes a reading the page. A row that is the same, or stands where the changed one stood, keeps its id.
func (self *Markdown) take(reading *markdownReading) {
	self.revision += 1
	before := []*markdownBlock{}
	if self.reading != nil {
		before = self.reading.blocks
	}
	first, last := 0, 0
	for first < min(len(before), len(reading.blocks)) && before[first].key == reading.blocks[first].key {
		first += 1
	}
	for last < min(len(before), len(reading.blocks))-first && before[len(before)-1-last].key == reading.blocks[len(reading.blocks)-1-last].key {
		last += 1
	}
	for i, block := range reading.blocks {
		if i < first || len(reading.blocks)-i <= last {
			if block.row.Id == 0 {
				// written as before, and read anew since an address that it uses may be another
				held := before[min(i, len(before)-1)]
				if i >= first {
					held = before[len(before)-(len(reading.blocks)-i)]
				}
				block.row.Id, block.row.Revision = held.row.Id, self.revision
			}
			continue
		}
		if i < len(before)-last {
			block.row.Id = before[i].row.Id
		} else {
			self.nextId += 1
			block.row.Id = self.nextId
		}
		block.row.Revision = self.revision
	}
	self.reading = reading
	self.show()
}

// The rows with the empty one that the text doesn't have.
func (self *Markdown) show() {
	rows := make([]*PageRow, 0, len(self.reading.blocks)+1)
	for _, block := range self.reading.blocks {
		rows = append(rows, self.edged(block.row))
	}
	if len(rows) == 0 && self.pending == nil {
		self.nextId += 1
		self.pending = &markdownPending{id: self.nextId}
	}
	if self.pending != nil {
		at := 0
		if self.pending.afterId != 0 {
			_, held := rowOf(rows, self.pending.afterId)
			at = held + 1
		}
		row := &PageRow{Id: self.pending.id, Kind: RowText, CanEdit: true, Revision: self.revision}
		if at > 0 {
			row.Quote = rows[at-1].Quote
		}
		rows = slices.Insert(rows, at, row)
	}
	self.rows = rows
}

// The row with the spaces at the edge of its text.
func (self *Markdown) edged(row *PageRow) *PageRow {
	edges := self.edges
	if edges == nil || edges.place.id != row.Id {
		return row
	}
	shown := *row
	shown.Revision = self.revision
	if !edges.place.inCell {
		text := edges.around(row.styled())
		shown.Text, shown.Marks = text.text, text.marks
		return &shown
	}
	shown.Cells = slices.Clone(row.Cells)
	cells := slices.Clone(row.Cells[edges.place.row])
	text := edges.around(styled{text: cells[edges.place.column].Text, marks: cells[edges.place.column].Marks})
	cells[edges.place.column].Text, cells[edges.place.column].Marks = text.text, text.marks
	shown.Cells[edges.place.row] = cells
	return &shown
}

func (self *markdownEdges) around(text styled) styled {
	if self == nil {
		return text
	}
	return styled{text: self.left}.joined(text).joined(styled{text: self.right})
}

// The edges that stand at a place, nil for none.
func (self *Markdown) edgesAt(where place) *markdownEdges {
	if self.edges == nil || self.edges.place != where {
		return nil
	}
	return self.edges
}

// The step in the text without its edges, which go.
func (self *Markdown) withoutEdges(step *Step) *Step {
	edges := self.edgesAt(step.place())
	self.edges = nil
	if edges == nil {
		return step
	}
	size := len(self.styledAt(step.place()).text)
	held := *step
	held.Start = min(max(step.Start-len(edges.left), 0), size)
	held.End = min(max(step.End-len(edges.left), 0), size)
	return &held
}

// The text without the spaces at its edges.
func (self styled) trimmed() styled {
	start := len(self.text) - len(strings.TrimLeft(self.text, " \n"))
	return self.part(start, max(start, len(strings.TrimRight(self.text, " \n"))))
}

// Shows the spaces at the edges of shown, whose middle the text holds.
func (self *Markdown) keepEdges(where place, shown styled) {
	start := len(shown.text) - len(strings.TrimLeft(shown.text, " \n"))
	end := max(start, len(strings.TrimRight(shown.text, " \n")))
	if self.edges = nil; start > 0 || end < len(shown.text) {
		self.edges = &markdownEdges{place: where, left: shown.text[:start], right: shown.text[end:]}
	}
	self.revision += 1
	self.show()
}

func (self *Markdown) block(id int64) (*markdownBlock, int) {
	for i, block := range self.reading.blocks {
		if block.row.Id == id {
			return block, i
		}
	}
	return nil, -1
}

// Makes one change of the page. The edit is nil where only the page changed: an empty row that the text can't hold. An
// error changes nothing.
func (self *Markdown) Do(step *Step) (*TextEdit, error) {
	if !textFits(step.Text) {
		return nil, refused(RefusedValue)
	}
	if step.Op == OpText {
		return self.edit(step)
	}
	if step.Op == OpReplace {
		return self.replaceRows(step)
	}
	if self.edges != nil && (step.Op != OpStyle || step.Start != step.End) {
		step = self.withoutEdges(step)
		self.show()
	}
	switch step.Op {
	case OpStyle:
		return self.style(step, step.Kind, "", step.On)
	case OpLink:
		if step.Text != "" && !linkFits(step.Text) {
			return nil, refused(RefusedValue)
		}
		return self.style(step, MarkLink, step.Text, step.Text != "")
	case OpKind:
		return self.setKind(step.Id, step.Kind, step.Level)
	case OpIndent:
		return self.indent(step.Id, step.On)
	case OpCheck:
		return self.check(step.Id, step.On)
	case OpJoin:
		return self.join(step.Id)
	case OpAddRow:
		return self.addRow(step.Id, step.Kind, step.Level)
	case OpRemoveRow:
		return self.removeRow(step.Id)
	case OpTableRow, OpTableColumn:
		return self.changeTable(step)
	}
	return nil, refused(RefusedKept)
}

// Takes the first of the texts that reads as wanted.
func (self *Markdown) try(texts func(yield func(string) bool), wanted func(*markdownReading) bool) (*TextEdit, error) {
	var edit *TextEdit
	count := 0
	for text := range texts {
		if count += 1; count > 40 {
			break
		}
		reading, err := self.read(text)
		if err != nil {
			return nil, refused(RefusedTooLarge)
		}
		if !wanted(reading) {
			continue
		}
		edit = textEditOf(self.reading.text, text)
		self.pending, self.typing, self.edges = nil, nil, nil
		self.take(reading)
		return edit, nil
	}
	return nil, refused(RefusedKept)
}

// The one replacement that makes after of before.
func textEditOf(before string, after string) *TextEdit {
	start := 0
	for start < min(len(before), len(after)) && before[start] == after[start] {
		start += 1
	}
	for start > 0 && (start < len(before) && !utf8.RuneStart(before[start]) || start < len(after) && !utf8.RuneStart(after[start])) {
		start -= 1
	}
	end, next := len(before), len(after)
	for end > start && next > start && before[end-1] == after[next-1] {
		end -= 1
		next -= 1
	}
	for next < len(after) && !utf8.RuneStart(after[next]) {
		end += 1
		next += 1
	}
	return &TextEdit{Start: start, End: end, Text: after[start:next]}
}

// Whether the rows of reading are the page's rows with those from at up to at+count as rows says. A row that wasn't
// meant to change has its text, kind and place in lists and quotes. nil says that the rows after may be set in anew.
func (self *Markdown) reads(reading *markdownReading, at int, count int, rows []*PageRow, isLoose bool) bool {
	before := self.reading.blocks
	if len(reading.blocks) != len(before)-count+len(rows) {
		return false
	}
	for i, block := range reading.blocks {
		wanted := (*PageRow)(nil)
		switch {
		case i < at:
			wanted = before[i].row
		case i < at+len(rows):
			wanted = rows[i-at]
		default:
			wanted = before[i-len(rows)+count].row
		}
		if row := block.row; row == wanted {
			continue
		} else if !sameRow(row, wanted, isLoose) {
			return false
		}
	}
	return true
}

func sameRow(row *PageRow, wanted *PageRow, isLoose bool) bool {
	if row.Kind != wanted.Kind || row.Level != wanted.Level || row.Quote != wanted.Quote || !isLoose && row.Indent != wanted.Indent || row.IsChecked != wanted.IsChecked || row.Target != wanted.Target || len(row.Cells) != len(wanted.Cells) {
		return false
	}
	for i, line := range row.Cells {
		if len(line) != len(wanted.Cells[i]) {
			return false
		}
		for j, cell := range line {
			other := wanted.Cells[i][j]
			if !(styled{text: cell.Text, marks: cell.Marks}).looseEqual(styled{text: other.Text, marks: other.Marks}) {
				return false
			}
		}
	}
	return (styled{text: row.Text, marks: row.Marks}).looseEqual(styled{text: wanted.Text, marks: wanted.Marks})
}

func (self *PageRow) with(text styled) *PageRow {
	row := *self
	row.Text, row.Marks = text.text, text.marks
	return &row
}

func (self *PageRow) styled() styled { return styled{text: self.Text, marks: self.Marks} }

// What stands before the lines of a new row beside block: the quotes that it is in.
func (self *markdownBlock) quotePrefix() string {
	if self.row.Quote == 0 {
		return ""
	}
	end := strings.LastIndexByte(self.outer, '>')
	if end < 0 {
		return strings.Repeat("> ", self.row.Quote)
	}
	return strings.TrimRight(self.outer[:end+1], " ") + " "
}

// How the text of a kind of row is written anew.
func (self *markdownBlock) written(text styled) string {
	switch self.row.Kind {
	case RowCode:
		return text.text
	case RowHeading:
		return strings.ReplaceAll(text.markdown(self.inline.pictures, " "), "\n", " ")
	}
	return text.markdown(self.inline.pictures, "\\\n")
}

// The text with the lines of block replaced by whole.
func (self *Markdown) withLines(block *markdownBlock, whole string) string {
	text := self.reading.text
	return text[:block.start] + whole + text[block.end:]
}

// A code block written anew.
func (self *markdownBlock) codeLines(code string) string {
	if self.fence == "" {
		lines := strings.Split(code, "\n")
		for i, line := range lines {
			if line != "" {
				lines[i] = self.rest + line
			}
		}
		return strings.Join(lines, "\n")
	}
	fence := self.fence
	for strings.Contains("\n"+code, "\n"+fence) {
		fence += fence[:1]
	}
	lines := self.outer + self.sign + fence + self.row.Language + "\n"
	if code != "" {
		lines += self.rest + strings.ReplaceAll(code, "\n", "\n"+self.rest) + "\n"
	}
	return lines + self.rest + fence
}

// The whole row written anew with text.
func (self *markdownBlock) whole(text styled) string {
	if self.row.Kind == RowCode {
		return self.codeLines(text.text)
	}
	return self.outer + self.sign + strings.ReplaceAll(self.written(text), "\n", "\n"+self.rest)
}

// What the person types is read as they see it: a line break inside a row is U+2028.
func (self *Markdown) edit(step *Step) (*TextEdit, error) {
	if self.pending != nil && step.Id == self.pending.id {
		return self.writePending(step.Text)
	}
	block, at := self.block(step.Id)
	if block == nil {
		return nil, refused(RefusedGone)
	}
	if step.Cell {
		return self.editCell(block, at, step)
	}
	row := block.row
	if block.inline == nil || !row.CanEdit {
		return nil, refused(RefusedKept)
	}
	shown := self.edgesAt(step.place()).around(row.styled())
	if !shown.fits(step.Start, step.End) || shown.touchesKept(step.Start, step.End) {
		return nil, refused(RefusedKept)
	}
	if row.Kind == RowCode || row.Kind == RowSource {
		return self.editSource(block, at, step)
	}
	if before, after, isSplit := strings.Cut(step.Text, "\n"); isSplit {
		if before != "" || after != "" || step.Start != step.End {
			return self.editLines(step)
		}
		return self.split(block, at, self.withoutEdges(step).Start)
	}
	text := strings.ReplaceAll(step.Text, "\u2028", "\n")
	if text == "\n" && step.End < len(shown.text) {
		// the space at a break isn't there in Markdown
		held := *step
		for held.Start > 0 && shown.text[held.Start-1] == ' ' {
			held.Start -= 1
		}
		for held.End < len(shown.text) && shown.text[held.End] == ' ' {
			held.End += 1
		}
		step = &held
	}
	shown = self.withTyping(shown.edited(step.Start, step.End, text), step.place(), step.Start, step.End, text)
	expected := shown.trimmed()
	typing := self.typing
	if expected.text == "" && row.Kind == RowText {
		// nothing is left of a paragraph: it is an empty row until it is written in again
		edit, err := self.removeRow(row.Id)
		if err != nil {
			return nil, err
		}
		afterId := int64(0)
		if at > 0 {
			afterId = self.reading.blocks[at-1].row.Id
		}
		self.pending = &markdownPending{id: row.Id, afterId: afterId}
		self.show()
		self.focusId, self.focusAt = row.Id, 0
		return edit, nil
	}
	var edit *TextEdit
	if !expected.looseEqual(row.styled()) {
		var err error
		change := textEditOf(row.Text, expected.text)
		wanted := row.with(expected)
		if edit, err = self.try(func(yield func(string) bool) {
			for source := range editedSources(block.inline, block.source(self.reading.text), change.Start, change.End, change.Text, "\\\n") {
				if readMarkdownInline(source, self.reading.definitions).looseEqual(expected) && !yield(self.withSource(block, source)) {
					return
				}
			}
			yield(self.withLines(block, block.whole(expected)))
		}, func(reading *markdownReading) bool { return self.reads(reading, at, 1, []*PageRow{wanted}, false) }); err != nil {
			return nil, err
		}
	}
	self.keepEdges(step.place(), shown)
	self.focusId, self.focusAt = row.Id, step.Start+len(text)
	self.keepTyping(typing, step.place(), shown, step.Start, step.End, text)
	return edit, nil
}

// The text with the source of a row's lines replaced, their beginnings kept where the lines are as many.
func (self *Markdown) withSource(block *markdownBlock, source string) string {
	text := self.reading.text
	lines := strings.Split(source, "\n")
	whole := strings.Builder{}
	at := block.start
	for i, line := range lines {
		if i < len(block.lines) {
			whole.WriteString(text[at : block.start+block.lines[i].start])
			whole.WriteString(line)
			at = block.start + block.lines[i].end
			continue
		}
		whole.WriteString("\n" + block.rest + line)
	}
	if len(lines) >= len(block.lines) {
		whole.WriteString(text[at:block.end])
	} else {
		// what follows the last line, the line under a heading
		whole.WriteString(text[block.start+block.lines[len(block.lines)-1].end : block.end])
	}
	return text[:block.start] + whole.String() + text[block.end:]
}

// The ways to write text in place of start to end in the source of a row, the nearest first: as it is, then with
// backslashes, at each place in the source that is shown at start.
func editedSources(inline *markdownInline, source string, start int, end int, text string, lineBreak string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		// the source without what is taken out
		cuts := []splice{}
		for _, piece := range inline.pieces {
			from, to := max(piece.shownStart, start), min(piece.shownEnd, end)
			if from >= to {
				continue
			}
			if piece.isExact {
				cuts = append(cuts, splice{start: piece.sourceStart + from - piece.shownStart, end: piece.sourceStart + to - piece.shownStart})
			} else {
				cuts = append(cuts, splice{start: piece.sourceStart, end: piece.sourceEnd})
			}
		}
		places := []int{}
		if len(cuts) > 0 {
			places = append(places, cuts[0].start)
		} else {
			for at := range inline.shownAt {
				if inline.shownAt[at] == start && (at == len(source) || utf8.RuneStart(source[at])) && !insidePiece(inline.pieces, at) {
					places = append(places, at)
				}
			}
			if len(places) > 12 {
				places = places[:12]
			}
		}
		for _, written := range slices.Compact([]string{strings.ReplaceAll(text, "\n", lineBreak), strings.ReplaceAll(escapeMarkdown(text, false), "\n", lineBreak), strings.ReplaceAll(escapeMarkdown(text, true), "\n", lineBreak)}) {
			for _, at := range places {
				splices := slices.Clone(cuts)
				if len(splices) > 0 {
					splices[0].text = written
				} else {
					splices = []splice{{start: at, end: at, text: written}}
				}
				if !yield(string(applySplices([]byte(source), splices))) {
					return
				}
			}
		}
	}
}

// Whether a place in the source is inside of something that is shown as other text.
func insidePiece(pieces []markdownPiece, at int) bool {
	for _, piece := range pieces {
		if !piece.isExact && piece.sourceStart < at && at < piece.sourceEnd {
			return true
		}
	}
	return false
}

// A text with line breaks, pasted: each line is a row of its own.
func (self *Markdown) editLines(step *Step) (*TextEdit, error) {
	before := self.reading
	kept := *self
	restore := func() {
		pendingRevision := self.revision
		*self = kept
		self.revision = pendingRevision
	}
	id, start, end := step.Id, step.Start, step.End
	// the last line goes before what stood after the place, whose first spaces a new row doesn't hold
	spaces := ""
	if block, _ := self.block(id); block != nil && end <= len(block.row.Text) {
		rest := block.row.Text[end:]
		spaces = rest[:len(rest)-len(strings.TrimLeft(rest, " "))]
	}
	lines := strings.Split(step.Text, "\n")
	for i, line := range lines {
		if i > 0 {
			if _, err := self.edit(&Step{Op: OpText, Id: id, Start: start, End: start, Text: "\n"}); err != nil {
				restore()
				return nil, err
			}
			id, start, end = self.focusId, self.focusAt, self.focusAt
		}
		if line == "" && start == end {
			continue
		}
		isLast := i == len(lines)-1
		if isLast {
			line += spaces
		}
		if _, err := self.edit(&Step{Op: OpText, Id: id, Start: start, End: end, Text: line}); err != nil {
			restore()
			return nil, err
		}
		if isLast {
			self.focusAt -= len(spaces)
		}
		id, start = self.focusId, self.focusAt
		end = start
	}
	return textEditOf(before.text, self.reading.text), nil
}

func (self *Markdown) editSource(block *markdownBlock, at int, step *Step) (*TextEdit, error) {
	text := strings.ReplaceAll(step.Text, "\u2028", "\n")
	expected := styled{text: block.row.Text[:step.Start] + text + block.row.Text[step.End:]}
	wanted := block.row.with(expected)
	source := expected.text
	edit, err := self.try(func(yield func(string) bool) {
		if len(block.lines) > 0 && !yield(self.withSource(block, source)) || block.row.Kind == RowSource {
			return
		}
		if !yield(self.withLines(block, block.codeLines(source))) || block.fence != "" {
			return
		}
		fenced := *block
		fenced.fence, fenced.rest = "```", strings.TrimSuffix(block.rest, "    ")
		yield(self.withLines(block, fenced.codeLines(source)))
	}, func(reading *markdownReading) bool {
		if block.row.Kind == RowSource {
			// what is written there may become anything
			return true
		}
		return self.reads(reading, at, 1, []*PageRow{wanted}, false)
	})
	if err != nil {
		return nil, err
	}
	self.focusId, self.focusAt = block.row.Id, step.Start+len(text)
	return edit, nil
}

func (self *Markdown) editCell(block *markdownBlock, at int, step *Step) (*TextEdit, error) {
	if block.row.Kind != RowTable || step.Row < 0 || step.Row >= len(block.cells) || step.Column < 0 || step.Column >= len(block.cells[step.Row]) {
		return nil, refused(RefusedGone)
	}
	cell := block.cells[step.Row][step.Column]
	shown := self.edgesAt(step.place()).around(cell.inline.styled)
	if !shown.fits(step.Start, step.End) || shown.touchesKept(step.Start, step.End) {
		return nil, refused(RefusedKept)
	}
	text := strings.ReplaceAll(strings.ReplaceAll(step.Text, "\u2028", "\n"), "\t", " ")
	shown = self.withTyping(shown.edited(step.Start, step.End, text), step.place(), step.Start, step.End, text)
	expected := shown.trimmed()
	typing := self.typing
	var edit *TextEdit
	if !expected.looseEqual(cell.inline.styled) {
		var err error
		change := textEditOf(cell.inline.text, expected.text)
		if edit, err = self.writeCell(block, at, step.Row, step.Column, expected, editedSources(cell.inline, self.cellSource(block, &cell), change.Start, change.End, change.Text, "<br>")); err != nil {
			return nil, err
		}
	}
	self.keepEdges(step.place(), shown)
	self.focusId, self.focusAt = block.row.Id, step.Start+len(text)
	self.keepTyping(typing, step.place(), shown, step.Start, step.End, text)
	return edit, nil
}

func (self *Markdown) cellSource(block *markdownBlock, cell *markdownCell) string {
	return self.reading.text[block.start+cell.start : block.start+cell.end]
}

// Writes a cell as expected, by one of the sources or anew.
func (self *Markdown) writeCell(block *markdownBlock, at int, row int, column int, expected styled, sources func(yield func(string) bool)) (*TextEdit, error) {
	cell := block.cells[row][column]
	wanted := *block.row
	wanted.Cells = make([][]PageCell, len(block.row.Cells))
	for i, line := range block.row.Cells {
		wanted.Cells[i] = slices.Clone(line)
	}
	wanted.Cells[row][column].Text, wanted.Cells[row][column].Marks = expected.text, expected.marks
	text := self.reading.text
	put := func(source string) string {
		if cell.isMade {
			raws := self.tableSources(block)
			raws[row][column] = source
			return self.withLines(block, tableLines(block, raws))
		}
		return text[:block.start+cell.start] + source + text[block.start+cell.end:]
	}
	return self.try(func(yield func(string) bool) {
		for source := range sources {
			if strings.Contains(source, "|") {
				source = strings.ReplaceAll(strings.ReplaceAll(source, `\|`, "|"), "|", `\|`)
			}
			if readMarkdownInline(source, self.reading.definitions).looseEqual(expected) && !yield(put(source)) {
				return
			}
		}
		source := strings.TrimSpace(expected.markdown(cell.inline.pictures, "<br>"))
		yield(put(source))
	}, func(reading *markdownReading) bool { return self.reads(reading, at, 1, []*PageRow{&wanted}, false) })
}

func (self *Markdown) tableSources(block *markdownBlock) [][]string {
	raws := make([][]string, len(block.cells))
	for i, line := range block.cells {
		for j := range line {
			raws[i] = append(raws[i], self.cellSource(block, &line[j]))
		}
	}
	return raws
}

// A table written anew with these sources of its cells. The columns keep the side that they stand to.
func tableLines(block *markdownBlock, raws [][]string) string {
	signs := block.columnSigns
	lines := []string{}
	for i, line := range raws {
		first := block.rest
		if i == 0 {
			first = block.outer + block.sign
		}
		lines = append(lines, first+"| "+strings.Join(line, " | ")+" |")
		if i == 0 {
			lines = append(lines, block.rest+"| "+strings.Join(signs, " | ")+" |")
		}
	}
	return strings.Join(lines, "\n")
}

func (self *Markdown) changeTable(step *Step) (*TextEdit, error) {
	block, at := self.block(step.Id)
	if block == nil || block.row.Kind != RowTable {
		return nil, refused(RefusedGone)
	}
	raws := self.tableSources(block)
	wanted := *block.row
	wanted.Cells = make([][]PageCell, len(block.row.Cells))
	for i, line := range block.row.Cells {
		wanted.Cells[i] = slices.Clone(line)
	}
	changed := *block
	changed.columnSigns = slices.Clone(block.columnSigns)
	columns := len(raws[0])
	switch {
	case step.Op == OpTableRow && step.On:
		// the first row is the head, and stays it
		if step.Row < 1 || step.Row > len(raws) {
			return nil, refused(RefusedShape)
		}
		raws = slices.Insert(raws, step.Row, make([]string, columns))
		wanted.Cells = slices.Insert(wanted.Cells, step.Row, make([]PageCell, columns))
	case step.Op == OpTableRow:
		if step.Row < 1 || step.Row >= len(raws) {
			return nil, refused(RefusedShape)
		}
		raws = slices.Delete(raws, step.Row, step.Row+1)
		wanted.Cells = slices.Delete(wanted.Cells, step.Row, step.Row+1)
	case step.On:
		if step.Column < 0 || step.Column > columns || (columns+1)*len(raws) > self.limits.CellCount {
			return nil, refused(RefusedShape)
		}
		for i := range raws {
			raws[i] = slices.Insert(raws[i], step.Column, "")
			wanted.Cells[i] = slices.Insert(wanted.Cells[i], step.Column, PageCell{})
		}
		changed.columnSigns = slices.Insert(changed.columnSigns, step.Column, "---")
	default:
		if step.Column < 0 || step.Column >= columns || columns == 1 {
			return nil, refused(RefusedShape)
		}
		for i := range raws {
			raws[i] = slices.Delete(raws[i], step.Column, step.Column+1)
			wanted.Cells[i] = slices.Delete(wanted.Cells[i], step.Column, step.Column+1)
		}
		changed.columnSigns = slices.Delete(changed.columnSigns, step.Column, step.Column+1)
	}
	return self.try(func(yield func(string) bool) { yield(self.withLines(block, tableLines(&changed, raws))) },
		func(reading *markdownReading) bool { return self.reads(reading, at, 1, []*PageRow{&wanted}, false) })
}

// Switches a style, or puts a link on or takes it off.
func (self *Markdown) style(step *Step, kind string, target string, on bool) (*TextEdit, error) {
	if kind != MarkLink && (!isStyle(kind) || kind == MarkUnderline) {
		return nil, refused(RefusedKept)
	}
	if self.pending != nil && step.Id == self.pending.id {
		self.switchTyping(step.place(), 0, styled{}, kind, on)
		return nil, nil
	}
	block, at := self.block(step.Id)
	if block == nil {
		return nil, refused(RefusedGone)
	}
	inline := block.inline
	if step.Cell {
		if block.row.Kind != RowTable || step.Row < 0 || step.Row >= len(block.cells) || step.Column < 0 || step.Column >= len(block.cells[step.Row]) {
			return nil, refused(RefusedGone)
		}
		inline = block.cells[step.Row][step.Column].inline
	} else if block.row.Kind == RowCode || block.row.Kind == RowSource || !block.row.CanEdit || inline == nil {
		return nil, refused(RefusedKept)
	}
	if step.Start != step.End && !inline.fits(step.Start, step.End) {
		return nil, refused(RefusedGone)
	}
	if step.Start == step.End {
		if kind == MarkLink {
			return nil, refused(RefusedKept)
		}
		self.switchTyping(step.place(), step.Start, self.edgesAt(step.place()).around(inline.styled), kind, on)
		return nil, nil
	}
	expected := inline.withStyle(kind, target, step.Start, step.End, on)
	if step.Cell {
		return self.writeCell(block, at, step.Row, step.Column, expected, func(yield func(string) bool) {})
	}
	edit, err := self.try(func(yield func(string) bool) { yield(self.withLines(block, block.whole(expected))) },
		func(reading *markdownReading) bool {
			return self.reads(reading, at, 1, []*PageRow{block.row.with(expected)}, false)
		})
	if err == nil {
		self.focusId, self.focusAt = block.row.Id, step.End
	}
	return edit, err
}

// Remembers a style for what is typed next at a place.
func (self *Markdown) switchTyping(where place, at int, held styled, kind string, on bool) {
	self.typing = switchedTyping(self.typing, where, at, held, kind, on)
}

func switchedTyping(typing *typingStyles, where place, at int, held styled, kind string, on bool) *typingStyles {
	if typing == nil || typing.place != where || typing.at != at {
		typing = &typingStyles{place: where, at: at, styles: map[string]bool{}}
		for _, one := range held.marks {
			if isStyle(one.Kind) && one.Kind != MarkCode && one.Start < at && at <= one.End {
				typing.styles[one.Kind] = true
			}
		}
	} else {
		styles := maps.Clone(typing.styles)
		typing = &typingStyles{place: where, at: at, styles: styles}
	}
	typing.styles[kind] = on
	return typing
}

func (self *Markdown) withTyping(text styled, where place, start int, end int, typed string) styled {
	return self.typing.apply(text, where, start, end, typed)
}

// The text with the styles that were switched for what was typed there.
func (self *typingStyles) apply(text styled, where place, start int, end int, typed string) styled {
	if self == nil || self.place != where || self.at != start || start != end || typed == "" {
		return text
	}
	for kind, on := range self.styles {
		text = text.withStyle(kind, "", start, start+len(typed), on)
	}
	return text
}

// Lets the switched styles go on with the next letter. A style that ended at a space goes on after it too.
func (self *Markdown) keepTyping(typing *typingStyles, where place, held styled, start int, end int, typed string) {
	if typing != nil && typing.place == where && typing.at == start && start == end && typed != "" {
		self.typing = &typingStyles{place: where, at: start + len(typed), styles: typing.styles}
		return
	}
	if strings.TrimLeft(typed, " \n") != "" || typed == "" {
		return
	}
	styles := map[string]bool{}
	for _, one := range held.marks {
		if isStyle(one.Kind) && one.Kind != MarkCode && one.Start < start && one.End >= start {
			styles[one.Kind] = true
		}
	}
	if len(styles) > 0 {
		self.typing = &typingStyles{place: where, at: start + len(typed), styles: styles}
	}
}

func (self *Markdown) styledAt(where place) styled {
	block, _ := self.block(where.id)
	if block == nil {
		return styled{}
	}
	if where.inCell && where.row < len(block.cells) && where.column < len(block.cells[where.row]) {
		return block.cells[where.row][where.column].inline.styled
	}
	return block.row.styled()
}

// The styles that a letter typed at a place gets, or that all of start to end has.
func (self *Markdown) Styles(step *Step) []string {
	return stylesAt(self.edgesAt(step.place()).around(self.styledAt(step.place())), self.typing, step)
}

func stylesAt(held styled, typing *typingStyles, step *Step) []string {
	ids := []string{}
	for _, kind := range []string{MarkBold, MarkItalic, MarkStrike, MarkUnderline, MarkCode, MarkLink} {
		isOn := HasStyle(held.marks, kind, step.Start, step.End)
		if step.Start == step.End {
			isOn = slices.ContainsFunc(held.marks, func(one Mark) bool {
				return one.Kind == kind && one.Start < step.Start && (step.Start < one.End || step.Start == one.End && isStyle(kind) && kind != MarkCode)
			})
			if typing != nil && typing.place == step.place() && typing.at == step.Start && isStyle(kind) {
				isOn = typing.styles[kind]
			}
		}
		if isOn {
			ids = append(ids, kind)
		}
	}
	return ids
}

// The text that the page was read from, with the changes made on it.
func (self *Markdown) Text() string { return self.reading.text }

func (self *Markdown) Revision() int64 { return self.revision }
