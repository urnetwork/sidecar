package filedoc

// markdown_blocks.go -- a Markdown text cut into rows: CommonMark's blocks with GitHub's tables and check boxes, and the
// notes about a file that stand between two lines of dashes at its top.

import (
	"regexp"
	"strings"
	"sync"
)

// A line inside a quote or a list, without what stands before it there: from start up to end in the text.
type markdownLine struct {
	start int
	end   int
}

// One row and where the text has it. Places are from start on, so that a row that only moved stays as it was read.
type markdownBlock struct {
	row *PageRow
	// the whole lines, without the last line break
	start int
	end   int
	// what is before the row's own sign on its first line, the sign itself ("- [ ] ", "## "), and what is before the text
	// of the lines after
	outer string
	sign  string
	rest  string
	// of an item: what stands before its list, and its own sign without a box. They are others than outer and sign where a
	// list begins right inside an item, "- 1. "
	ownOuter string
	ownSign  string
	// the text of each line, from start on
	lines []markdownLine
	// the text of the lines, joined, for a row that has text
	inline *markdownInline
	// a table's cells: where each stands from start on, with the text in it. A cell that the line doesn't have is empty
	// and stands at the line's end
	cells [][]markdownCell
	// the signs under a table's head, "---" or ":-:", one a column
	columnSigns []string
	// a code block between two fences, and not one that is set in
	fence string
	// what the row is read from, for the next reading
	key string
}

type markdownCell struct {
	start  int
	end    int
	inline *markdownInline
	isMade bool
}

// The text of the lines, a line break between them.
func (self *markdownBlock) source(text string) string {
	if len(self.lines) == 1 {
		return text[self.start+self.lines[0].start : self.start+self.lines[0].end]
	}
	parts := make([]string, len(self.lines))
	for i, line := range self.lines {
		parts[i] = text[self.start+line.start : self.start+line.end]
	}
	return strings.Join(parts, "\n")
}

// Where a place in the source of the row stands in the whole text.
func (self *markdownBlock) textAt(at int) int {
	for i, line := range self.lines {
		size := line.end - line.start
		if at <= size || i == len(self.lines)-1 {
			return self.start + line.start + min(at, size)
		}
		at -= size + 1
	}
	return self.start
}

type markdownParser struct {
	text        string
	limit       int
	blocks      []*markdownBlock
	definitions map[string]string
	isFull      bool
}

// How deep quotes and lists go. What is deeper is text.
const markdownDepth = 24

// Where a row stands among quotes and lists.
type markdownContext struct {
	depth  int
	quote  int
	indent int
	// what stands before the content of its lines
	prefix string
	// the item that the next row begins, nil for none
	item *markdownItem
}

type markdownItem struct {
	kind      string
	label     string
	isChecked bool
	outer     string
	sign      string
	start     int
	ownOuter  string
	ownSign   string
}

var (
	markdownRule = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$`)
	})
	markdownHeading    = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(#{1,6})(?:[ \t]+|$)`) })
	markdownHeadingEnd = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`[ \t]+#+[ \t]*$`) })
	markdownFence      = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile("^(`{3,}|~{3,})[ \t]*([^`]*)$") })
	markdownBullet     = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^([-+*])([ \t]+|$)`) })
	markdownNumber     = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^([0-9]{1,9})([.)])([ \t]+|$)`) })
	markdownCheck      = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^\[([ xX])\][ \t]+`) })
	markdownUnderline  = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(=+|-+)[ \t]*$`) })
	markdownDefinition = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^\[((?:[^\[\]\\]|\\.)+)\]:[ \t]*(<[^<>\n]*>|[^\s<]\S*)(?:[ \t]+(?:"[^"]*"|'[^']*'|\([^()]*\)))?[ \t]*$`)
	})
	markdownColumns = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$`)
	})
	markdownHtmlBlock = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?i)(?:<(?:script|pre|style|textarea)(?:[\s>]|$)|<!--|<\?|<![a-z]|</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h1|h2|h3|h4|h5|h6|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th|thead|title|tr|track|ul)(?:\s|/?>|$))`)
	})
	markdownHtmlEnds = []struct{ start, end string }{{"<!--", "-->"}, {"<?", "?>"}, {"<script", "</script>"}, {"<pre", "</pre>"}, {"<style", "</style>"}, {"<textarea", "</textarea>"}}
)

// How far a line is set in, in columns, and how many bytes that is.
func markdownIndent(line string) (int, int) {
	columns, i := 0, 0
	for ; i < len(line); i += 1 {
		if line[i] == ' ' {
			columns += 1
		} else if line[i] == '\t' {
			columns += 4 - columns%4
		} else {
			break
		}
	}
	return columns, i
}

// The bytes at the start of line that make up at most columns.
func markdownSetIn(line string, columns int) int {
	held, i := 0, 0
	for i < len(line) && held < columns && (line[i] == ' ' || line[i] == '\t') {
		if line[i] == '\t' {
			held += 4 - held%4
		} else {
			held += 1
		}
		i += 1
	}
	return i
}

func (self *markdownParser) line(line markdownLine) string {
	return self.text[line.start:line.end]
}

// Reads the whole text. limit is the most rows.
func parseMarkdown(text string, limit int) *markdownParser {
	parser := &markdownParser{text: text, limit: limit, definitions: map[string]string{}}
	lines := []markdownLine{}
	for start := 0; start < len(text); {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text) - start
		}
		lines = append(lines, markdownLine{start: start, end: start + end})
		start += end + 1
	}
	if len(lines) > 1 && strings.TrimRight(parser.line(lines[0]), " \t") == "---" && strings.TrimSpace(parser.line(lines[1])) != "" {
		for i := 1; i < min(len(lines), 400); i += 1 {
			if mark := strings.TrimRight(parser.line(lines[i]), " \t"); mark == "---" || mark == "..." {
				parser.add(&markdownContext{}, RowSource, lines[:i+1], lines[:i+1])
				lines = lines[i+1:]
				break
			}
		}
	}
	parser.read(lines, &markdownContext{})
	return parser
}

// Whether a line that begins with c can only be text.
func isMarkdownTextStart(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c >= 0x80
}

// Whether a line begins something that a paragraph ends before.
func (self *markdownParser) interrupts(line string) bool {
	columns, at := markdownIndent(line)
	if columns >= 4 {
		return false
	}
	line = line[at:]
	if line != "" && isMarkdownTextStart(line[0]) {
		return false
	}
	if line == "" || line[0] == '>' || markdownHeading().MatchString(line) || markdownFence().MatchString(line) || markdownRule().MatchString(line) || markdownHtmlBlock().MatchString(line) {
		return true
	}
	if match := markdownBullet().FindStringSubmatch(line); match != nil && match[2] != "" && strings.TrimSpace(line[len(match[0]):]) != "" {
		return true
	}
	match := markdownNumber().FindStringSubmatch(line)
	return match != nil && match[1] == "1" && match[3] != "" && strings.TrimSpace(line[len(match[0]):]) != ""
}

// A row over all of whole, with the text of its lines.
func (self *markdownParser) add(context *markdownContext, kind string, whole []markdownLine, lines []markdownLine) *markdownBlock {
	block := &markdownBlock{row: &PageRow{Kind: kind, Quote: context.quote, Indent: context.indent, CanEdit: true}, outer: context.prefix, rest: context.prefix}
	block.start = self.lineStart(whole[0].start)
	block.end = whole[len(whole)-1].end
	if item := context.item; item != nil {
		// the row is the item, unless something else is its first
		block.start, block.outer, block.sign = item.start, item.outer, item.sign
		block.ownOuter, block.ownSign = item.ownOuter, item.ownSign
		if kind == RowText {
			block.row.Kind, block.row.Label, block.row.IsChecked = item.kind, item.label, item.isChecked
		}
		context.item = nil
	}
	for _, line := range lines {
		block.lines = append(block.lines, markdownLine{start: line.start - block.start, end: line.end - block.start})
	}
	if len(self.blocks) >= self.limit {
		self.isFull = true
		return block
	}
	self.blocks = append(self.blocks, block)
	return block
}

func (self *markdownParser) lineStart(at int) int {
	return strings.LastIndexByte(self.text[:at], '\n') + 1
}

func (self *markdownParser) read(lines []markdownLine, context *markdownContext) {
	for i := 0; i < len(lines) && !self.isFull; {
		line := self.line(lines[i])
		columns, at := markdownIndent(line)
		inner := line[at:]
		if strings.TrimSpace(inner) == "" {
			i += 1
			continue
		}
		content := markdownLine{start: lines[i].start + at, end: lines[i].end}
		if columns >= 4 {
			i = self.setIn(lines, i, context)
			continue
		}
		if isMarkdownTextStart(inner[0]) {
			if i+1 < len(lines) && strings.Contains(inner, "|") {
				if end := self.table(lines, i, context); end > i {
					i = end
					continue
				}
			}
			i = self.paragraph(lines, i, context)
			continue
		}
		if match := markdownFence().FindStringSubmatch(inner); match != nil {
			i = self.fenced(lines, i, columns, match, context)
			continue
		}
		if match := markdownHeading().FindStringSubmatch(inner); match != nil {
			text := markdownLine{start: content.start + len(match[0]), end: content.end}
			held := self.line(text)
			held = strings.TrimRight(held, " \t")
			if closing := markdownHeadingEnd().FindStringIndex(held); closing != nil {
				held = held[:closing[0]]
			} else if strings.Trim(held, "#") == "" {
				held = ""
			}
			text.end = text.start + len(held)
			if text.end-text.start > markdownRowByteCount {
				i = self.paragraph(lines, i, context)
				continue
			}
			block := self.add(context, RowHeading, lines[i:i+1], []markdownLine{text})
			block.row.Level = len(match[1])
			block.sign += match[1] + " "
			i += 1
			continue
		}
		if markdownRule().MatchString(inner) {
			self.add(context, RowLine, lines[i:i+1], nil).row.CanEdit = false
			i += 1
			continue
		}
		if inner[0] == '>' && context.depth < markdownDepth {
			i = self.quoted(lines, i, context)
			continue
		}
		if context.depth < markdownDepth && (markdownBullet().MatchString(inner) || markdownNumber().MatchString(inner)) {
			i = self.list(lines, i, context)
			continue
		}
		if end := self.html(lines, i, inner); end > i {
			self.add(context, RowSource, lines[i:end], lines[i:end])
			i = end
			continue
		}
		if match := markdownDefinition().FindStringSubmatch(inner); match != nil {
			if name := markdownName(match[1]); self.definitions[name] == "" {
				self.definitions[name] = unescapeMarkdown(strings.Trim(match[2], "<>"))
			}
			self.add(context, RowSource, lines[i:i+1], []markdownLine{content})
			i += 1
			continue
		}
		if i+1 < len(lines) && strings.Contains(inner, "|") {
			if end := self.table(lines, i, context); end > i {
				i = end
				continue
			}
		}
		i = self.paragraph(lines, i, context)
	}
}

func (self *markdownParser) setIn(lines []markdownLine, first int, context *markdownContext) int {
	end := first
	held := []markdownLine{}
	for i := first; i < len(lines); i += 1 {
		line := self.line(lines[i])
		columns, _ := markdownIndent(line)
		if strings.TrimSpace(line) == "" {
			held = append(held, markdownLine{start: min(lines[i].start+4, lines[i].end), end: lines[i].end})
			continue
		}
		if columns < 4 {
			break
		}
		held = append(held, markdownLine{start: lines[i].start + markdownSetIn(line, 4), end: lines[i].end})
		end = i + 1
	}
	block := self.add(context, RowCode, lines[first:end], held[:end-first])
	block.rest += "    "
	return end
}

func (self *markdownParser) fenced(lines []markdownLine, first int, columns int, match []string, context *markdownContext) int {
	fence := match[1]
	held := []markdownLine{}
	end := len(lines)
	for i := first + 1; i < len(lines); i += 1 {
		line := self.line(lines[i])
		lineColumns, at := markdownIndent(line)
		inner := strings.TrimRight(line[at:], " \t")
		if lineColumns < 4 && len(inner) >= len(fence) && strings.Trim(inner, fence[:1]) == "" {
			end = i + 1
			break
		}
		held = append(held, markdownLine{start: lines[i].start + markdownSetIn(line, columns), end: lines[i].end})
	}
	block := self.add(context, RowCode, lines[first:end], held)
	block.fence = fence
	block.rest += strings.Repeat(" ", columns)
	block.row.Language, _, _ = strings.Cut(strings.TrimSpace(match[2]), " ")
	return end
}

// Where the HTML that begins at line first ends, first for none.
func (self *markdownParser) html(lines []markdownLine, first int, inner string) int {
	if inner[0] != '<' {
		return first
	}
	isBlock := markdownHtmlBlock().MatchString(inner)
	if !isBlock {
		// any other tag, alone on its line
		if tag := markdownHtml().FindString(inner); tag == "" || strings.TrimSpace(inner[len(tag):]) != "" {
			return first
		}
	}
	for _, one := range markdownHtmlEnds {
		if len(inner) < len(one.start) || !strings.EqualFold(inner[:len(one.start)], one.start) {
			continue
		}
		for i := first; i < len(lines); i += 1 {
			if strings.Contains(strings.ToLower(self.line(lines[i])), one.end) {
				return i + 1
			}
		}
		return len(lines)
	}
	end := first
	for end < len(lines) && strings.TrimSpace(self.line(lines[end])) != "" {
		end += 1
	}
	return end
}

func (self *markdownParser) quoted(lines []markdownLine, first int, context *markdownContext) int {
	held := []markdownLine{}
	end := first
	sign := ""
	isText := false
	for ; end < len(lines); end += 1 {
		line := self.line(lines[end])
		columns, at := markdownIndent(line)
		if columns < 4 && at < len(line) && line[at] == '>' {
			at += 1
			if at < len(line) && line[at] == ' ' {
				at += 1
			}
			if sign == "" {
				sign = line[:at]
				if !strings.HasSuffix(sign, " ") {
					sign += " "
				}
			}
			held = append(held, markdownLine{start: lines[end].start + at, end: lines[end].end})
			inner := strings.TrimSpace(line[at:])
			isText = inner != "" && !markdownHeading().MatchString(inner) && !markdownFence().MatchString(inner) && !markdownRule().MatchString(inner)
			continue
		}
		if !isText || strings.TrimSpace(line) == "" || self.interrupts(line) {
			break
		}
		// a paragraph goes on without its sign
		held = append(held, lines[end])
	}
	inside := &markdownContext{depth: context.depth + 1, quote: context.quote + 1, indent: context.indent, prefix: context.prefix + sign}
	count := len(self.blocks)
	if item := context.item; item != nil {
		inside.item = &markdownItem{kind: item.kind, label: item.label, isChecked: item.isChecked, outer: item.outer, sign: item.sign + sign, start: item.start, ownOuter: item.ownOuter, ownSign: item.ownSign}
		context.item = nil
	}
	if self.read(held, inside); len(self.blocks) == count {
		// a quote with nothing in it
		self.add(inside, RowText, lines[first:end], held[:1])
	}
	return end
}

type markdownItemSign struct {
	kind   string
	number int
	// the letter that the items of one list share
	letter string
	sign   string
	// how far the item's content is set in
	width int
}

func markdownSign(line string) (*markdownItemSign, bool) {
	columns, at := markdownIndent(line)
	if columns >= 4 {
		return nil, false
	}
	inner := line[at:]
	if inner != "" && isMarkdownTextStart(inner[0]) || markdownRule().MatchString(inner) {
		return nil, false
	}
	one := &markdownItemSign{kind: RowBullet}
	space := ""
	if match := markdownBullet().FindStringSubmatch(inner); match != nil {
		one.letter, one.sign, space = match[1], match[1], match[2]
	} else if match := markdownNumber().FindStringSubmatch(inner); match != nil {
		one.kind, one.letter, one.sign, space = RowNumber, match[2], match[1]+match[2], match[3]
		for _, digit := range match[1] {
			one.number = 10*one.number + int(digit-'0')
		}
	} else {
		return nil, false
	}
	spaceColumns, _ := markdownIndent(space)
	if spaceColumns == 0 || spaceColumns > 4 || strings.TrimSpace(inner[len(one.sign)+len(space):]) == "" {
		spaceColumns = 1
	}
	one.width = columns + len(one.sign) + spaceColumns
	one.sign = line[:at] + one.sign + strings.Repeat(" ", spaceColumns)
	return one, true
}

func (self *markdownParser) list(lines []markdownLine, first int, context *markdownContext) int {
	start, _ := markdownSign(self.line(lines[first]))
	number := start.number
	i := first
	for i < len(lines) && !self.isFull {
		sign, ok := markdownSign(self.line(lines[i]))
		if !ok || sign.kind != start.kind || sign.letter != start.letter {
			break
		}
		line := self.line(lines[i])
		held := []markdownLine{{start: lines[i].start + min(len(line), markdownItemStart(line, sign)), end: lines[i].end}}
		isEmpty := strings.TrimSpace(self.line(held[0])) == ""
		isText := !isEmpty
		end := i + 1
		for blank := 0; end < len(lines); end += 1 {
			next := self.line(lines[end])
			columns, _ := markdownIndent(next)
			if strings.TrimSpace(next) == "" {
				blank += 1
				if isEmpty && blank == 1 && len(held) == 1 {
					// an item that begins with an empty line ends there
					break
				}
				held = append(held, markdownLine{start: lines[end].end, end: lines[end].end})
				isText = false
				continue
			}
			if columns >= sign.width {
				held = append(held, markdownLine{start: lines[end].start + markdownSetIn(next, sign.width), end: lines[end].end})
				isText = true
				blank = 0
				continue
			}
			if !isText || blank > 0 || self.interrupts(next) {
				break
			}
			if _, isItem := markdownSign(next); isItem {
				break
			}
			held = append(held, lines[end])
		}
		for len(held) > 1 && self.line(held[len(held)-1]) == "" {
			held = held[:len(held)-1]
			end -= 1
		}
		item := &markdownItem{kind: sign.kind, outer: context.prefix, sign: sign.sign, start: self.lineStart(lines[i].start), ownOuter: context.prefix, ownSign: sign.sign}
		if context.item != nil {
			// a list right inside an item
			item.outer, item.sign, item.start = context.item.outer, context.item.sign+sign.sign, context.item.start
			context.item = nil
		}
		if sign.kind == RowNumber {
			item.label = formatInt(number) + sign.letter
		}
		if match := markdownCheck().FindStringSubmatch(self.line(held[0])); match != nil && sign.kind == RowBullet {
			item.kind, item.isChecked = RowCheck, match[1] != " "
			item.sign += match[0]
			held[0].start += len(match[0])
		} else if trimmed := strings.TrimRight(self.line(held[0]), " \t"); (trimmed == "[ ]" || trimmed == "[x]" || trimmed == "[X]") && sign.kind == RowBullet {
			// nothing is written beside its box
			item.kind, item.isChecked = RowCheck, trimmed != "[ ]"
			item.sign += trimmed + " "
			held[0].start = held[0].end
		}
		inside := &markdownContext{depth: context.depth + 1, quote: context.quote, indent: context.indent + 1, prefix: context.prefix + strings.Repeat(" ", sign.width), item: item}
		if strings.TrimSpace(self.line(held[0])) == "" {
			block := self.add(inside, RowText, held[:1], held[:1])
			block.row.Indent = context.indent
			held = held[1:]
		}
		count := len(self.blocks)
		self.read(held, inside)
		if len(self.blocks) > count && isListRow(self.blocks[count].row.Kind) && self.blocks[count].sign == item.sign {
			self.blocks[count].row.Indent = context.indent
		}
		number += 1
		i = end
	}
	return i
}

func isListRow(kind string) bool {
	return kind == RowBullet || kind == RowNumber || kind == RowCheck
}

// Where the content of an item begins on its line.
func markdownItemStart(line string, sign *markdownItemSign) int {
	columns, at := markdownIndent(line)
	at += len(strings.TrimSpace(sign.sign))
	return at + markdownSetIn(line[min(at, len(line)):], sign.width-columns-len(strings.TrimSpace(sign.sign)))
}

func (self *markdownParser) paragraph(lines []markdownLine, first int, context *markdownContext) int {
	held := []markdownLine{}
	i := first
	level := 0
	for ; i < len(lines); i += 1 {
		line := self.line(lines[i])
		if i > first {
			columns, at := markdownIndent(line)
			if match := markdownUnderline().FindString(line[at:min(len(line), at+1000)]); match != "" && columns < 4 {
				level = 1
				if match[0] == '-' {
					level = 2
				}
				i += 1
				break
			}
			if strings.TrimSpace(line) == "" || self.interrupts(line) {
				break
			}
		}
		_, at := markdownIndent(line)
		held = append(held, markdownLine{start: lines[i].start + at, end: lines[i].end})
	}
	last := &held[len(held)-1]
	last.end = last.start + len(strings.TrimRight(self.line(*last), " \t\r"))
	kind := RowText
	if level > 0 {
		kind = RowHeading
	}
	if held[len(held)-1].end-held[0].start > markdownRowByteCount {
		kind, level = RowSource, 0
	}
	block := self.add(context, kind, lines[first:i], held)
	block.row.Level = level
	if level > 0 {
		// written anew, it is a heading of one line
		block.sign += strings.Repeat("#", level) + " "
	}
	return i
}

// Where the cells of a line stand, without the space around them.
func markdownCells(text string, line markdownLine) []markdownLine {
	inner := text[line.start:line.end]
	at := len(inner) - len(strings.TrimLeft(inner, " \t"))
	end := len(strings.TrimRight(inner, " \t\r"))
	if at < end && inner[at] == '|' {
		at += 1
	}
	cells := []markdownLine{}
	start := at
	add := func(start int, end int) {
		cell := inner[start:end]
		left := len(cell) - len(strings.TrimLeft(cell, " \t"))
		if left == len(cell) && left > 0 {
			// an empty cell: what is written goes after its first space
			left = 1
			cells = append(cells, markdownLine{start: line.start + start + left, end: line.start + start + left})
			return
		}
		cells = append(cells, markdownLine{start: line.start + start + left, end: line.start + start + len(strings.TrimRight(cell, " \t"))})
	}
	for ; at < end; at += 1 {
		if inner[at] == '\\' {
			at += 1
		} else if inner[at] == '|' {
			add(start, at)
			start = at + 1
		}
	}
	if start < end {
		add(start, end)
	}
	return cells
}

func (self *markdownParser) table(lines []markdownLine, first int, context *markdownContext) int {
	if len(self.line(lines[first])) > markdownRowByteCount || len(self.line(lines[first+1])) > markdownRowByteCount {
		return first
	}
	columns := markdownColumns().FindString(strings.TrimSpace(self.line(lines[first+1])))
	head := markdownCells(self.text, lines[first])
	if columns == "" || len(head) != len(markdownCells(self.text, lines[first+1])) {
		return first
	}
	end := first + 2
	for end < len(lines) && strings.TrimSpace(self.line(lines[end])) != "" && !self.interrupts(self.line(lines[end])) {
		end += 1
	}
	block := self.add(context, RowTable, lines[first:end], lines[first:end])
	for _, sign := range markdownCells(self.text, lines[first+1]) {
		block.columnSigns = append(block.columnSigns, self.line(sign))
	}
	for i := first; i < end; i += 1 {
		if i == first+1 {
			continue
		}
		if len(self.line(lines[i])) > markdownRowByteCount {
			block.row.Kind, block.cells = RowSource, nil
			break
		}
		row := []markdownCell{}
		for column, cell := range markdownCells(self.text, lines[i]) {
			if column < len(head) {
				row = append(row, markdownCell{start: cell.start - block.start, end: cell.end - block.start})
			}
		}
		for len(row) < len(head) {
			row = append(row, markdownCell{start: lines[i].end - block.start, end: lines[i].end - block.start, isMade: true})
		}
		block.cells = append(block.cells, row)
	}
	return end
}
