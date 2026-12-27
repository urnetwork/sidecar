package filedoc

// markdown_rows.go -- rows that are put in, taken out, split, joined and made into others.

import (
	"slices"
	"strconv"
	"strings"
)

// Whether the row can become another kind, or another can become it.
func canChangeKind(kind string) bool {
	return kind == RowText || kind == RowHeading || kind == RowCode || isListRow(kind)
}

func (self *Markdown) idAt(at int) int64 {
	if at < 0 || at >= len(self.reading.blocks) {
		return 0
	}
	return self.reading.blocks[at].row.Id
}

// Shows an empty row after the row afterId and goes to it, or stays where the person is.
func (self *Markdown) putPending(afterId int64, focusId int64) {
	self.nextId += 1
	self.revision += 1
	self.pending = &markdownPending{id: self.nextId, afterId: afterId}
	self.typing = nil
	self.focusId, self.focusAt = focusId, 0
	if focusId == 0 {
		self.focusId = self.pending.id
	}
	self.show()
}

func (self *Markdown) dropPending() {
	self.pending = nil
	self.revision += 1
	self.show()
}

// The return key: a row ends at a place and another begins.
func (self *Markdown) split(block *markdownBlock, at int, place int) (*TextEdit, error) {
	row := block.row
	left, right := row.styled().part(0, place).trimmed(), row.styled().part(place, len(row.Text)).trimmed()
	if !isListRow(row.Kind) {
		if place == 0 {
			self.putPending(self.idAt(at-1), row.Id)
			return nil, nil
		}
		if place == len(row.Text) {
			self.putPending(row.Id, 0)
			return nil, nil
		}
		second := &PageRow{Kind: RowText, Quote: row.Quote, Indent: row.Indent}
		between := "\n" + strings.TrimRight(block.rest, " ") + "\n" + block.rest
		edit, err := self.try(func(yield func(string) bool) {
			if row.Kind == RowText {
				if !yield(self.cutAt(block, place, between)) {
					return
				}
			}
			yield(self.withLines(block, block.whole(left)+between+strings.ReplaceAll(right.markdown(block.inline.pictures, "\\\n"), "\n", "\n"+block.rest)))
		}, func(reading *markdownReading) bool {
			return self.reads(reading, at, 1, []*PageRow{row.with(left), second.with(right)}, false)
		})
		if err == nil {
			self.focusId, self.focusAt = self.idAt(at+1), 0
		}
		return edit, err
	}
	if row.Text == "" {
		// the return key in an empty item ends the list
		return self.join(row.Id)
	}
	sign := nextSign(block)
	rest := block.ownOuter + strings.Repeat(" ", len(strings.TrimSuffix(sign, "[ ] ")))
	second := &PageRow{Kind: row.Kind, Quote: row.Quote, Indent: row.Indent}
	between := "\n" + block.ownOuter + sign
	edit, err := self.try(func(yield func(string) bool) {
		if !yield(self.cutAt(block, place, between)) {
			return
		}
		yield(self.withLines(block, block.whole(left)+between+strings.ReplaceAll(right.markdown(block.inline.pictures, "\\\n"), "\n", "\n"+rest)))
	}, func(reading *markdownReading) bool {
		return self.reads(reading, at, 1, []*PageRow{row.with(left), second.with(right)}, false)
	})
	if err == nil {
		self.focusId, self.focusAt = self.idAt(at+1), 0
	}
	return edit, err
}

// The text with between put in where the row shows place.
func (self *Markdown) cutAt(block *markdownBlock, place int, between string) string {
	at := 0
	for at < len(block.inline.shownAt)-1 && (block.inline.shownAt[at] < place || insidePiece(block.inline.pieces, at)) {
		at += 1
	}
	text := self.reading.text
	cut := block.textAt(at)
	after := text[cut:]
	if len(between) > 0 && strings.HasPrefix(after, " ") {
		after = after[1:]
	}
	return text[:cut] + between + after
}

// The sign of the item after block's.
func nextSign(block *markdownBlock) string {
	sign := block.ownSign
	switch block.row.Kind {
	case RowCheck:
		return sign + "[ ] "
	case RowNumber:
		start := len(sign) - len(strings.TrimLeft(sign, " "))
		end := start
		for end < len(sign) && '0' <= sign[end] && sign[end] <= '9' {
			end += 1
		}
		if number, err := strconv.Atoi(strings.TrimRight(block.row.Label, ".)")); err == nil && number < 999999999 {
			return sign[:start] + formatInt(number+1) + sign[end:]
		}
	}
	return sign
}

// The sign of a new item, like its neighbours' where it stands among them.
func (self *Markdown) signFor(kind string, at int, outer string, before int) string {
	sign := "- "
	if kind == RowNumber {
		sign = "1. "
	}
	for _, i := range []int{before, at + 1} {
		if i < 0 || i >= len(self.reading.blocks) {
			continue
		}
		block := self.reading.blocks[i]
		isNumber := block.row.Kind == RowNumber
		if !isListRow(block.row.Kind) || isNumber != (kind == RowNumber) || block.ownOuter != outer {
			continue
		}
		if sign = block.ownSign; isNumber && i == before {
			sign = nextSign(block)
		}
		break
	}
	if kind == RowCheck {
		sign += "[ ] "
	}
	return sign
}

// The lines of a row of kind, that stands after outer, with a text.
func (self *Markdown) linesOf(kind string, level int, outer string, sign string, text styled, pictures map[string]string) string {
	switch kind {
	case RowCode:
		return (&markdownBlock{row: &PageRow{Kind: RowCode}, fence: "```", outer: outer, rest: outer}).codeLines(text.text)
	case RowHeading:
		return outer + strings.Repeat("#", level) + " " + text.markdown(pictures, " ")
	case RowText:
		return outer + strings.ReplaceAll(text.markdown(pictures, "\\\n"), "\n", "\n"+outer)
	}
	rest := outer + strings.Repeat(" ", len(strings.TrimSuffix(sign, "[ ] ")))
	return outer + sign + strings.ReplaceAll(text.markdown(pictures, "\\\n"), "\n", "\n"+rest)
}

func (self *Markdown) setKind(id int64, kind string, level int) (*TextEdit, error) {
	if !canChangeKind(kind) || kind == RowHeading && (level < 1 || level > 6) {
		return nil, refused(RefusedValue)
	}
	if self.pending != nil && self.pending.id == id {
		if kind == RowText {
			return nil, nil
		}
		return self.materialize(kind, level, styled{})
	}
	block, at := self.block(id)
	if block == nil {
		return nil, refused(RefusedGone)
	}
	row := block.row
	if row.Kind == kind && (kind != RowHeading || row.Level == level) {
		return nil, nil
	}
	isPlain := isListRow(row.Kind) && block.sign == block.ownSign || row.Kind == RowCheck && strings.HasPrefix(block.sign, block.ownSign+"[") || !isListRow(row.Kind) && !strings.ContainsAny(block.sign, "-+*.)")
	if !canChangeKind(row.Kind) || !isPlain || !row.CanEdit {
		return nil, refused(RefusedKept)
	}
	outer := block.outer
	text := row.styled()
	if kind == RowHeading {
		text.text = strings.ReplaceAll(text.text, "\n", " ")
	}
	if kind == RowCode {
		text.marks = nil
	}
	if text.text == "" && kind == RowText {
		// an empty item becomes an empty row, which the text can't hold
		edit, err := self.removeRow(id)
		if err != nil {
			return nil, err
		}
		self.putPending(self.idAt(at-1), 0)
		return edit, nil
	}
	whole := self.linesOf(kind, level, outer, self.signFor(kind, at, outer, at-1), text, block.inline.pictures)
	wanted := *row.with(text)
	wanted.Kind, wanted.Level, wanted.IsChecked = kind, 0, false
	if kind == RowHeading {
		wanted.Level = level
	}
	blank := strings.TrimRight(block.quotePrefix(), " ") + "\n"
	for _, isLoose := range []bool{false, true} {
		edit, err := self.try(func(yield func(string) bool) {
			source := self.reading.text
			for _, around := range [][2]string{{"", ""}, {blank, ""}, {"", "\n" + strings.TrimRight(blank, "\n")}, {blank, "\n" + strings.TrimRight(blank, "\n")}} {
				if !yield(source[:block.start] + around[0] + whole + around[1] + source[block.end:]) {
					return
				}
			}
		}, func(reading *markdownReading) bool {
			return self.reads(reading, at, 1, []*PageRow{&wanted}, isLoose)
		})
		if err == nil {
			self.focusId, self.focusAt = id, len(text.text)
			return edit, nil
		}
		if isLoose {
			return nil, err
		}
	}
	return nil, refused(RefusedKept)
}

func (self *Markdown) check(id int64, on bool) (*TextEdit, error) {
	block, at := self.block(id)
	if block == nil || block.row.Kind != RowCheck {
		return nil, refused(RefusedGone)
	}
	text := self.reading.text
	box := strings.LastIndexByte(text[block.start:block.start+block.lines[0].start], '[')
	if box < 0 {
		return nil, refused(RefusedKept)
	}
	box += block.start + 1
	letter := " "
	if on {
		letter = "x"
	}
	wanted := *block.row
	wanted.IsChecked = on
	return self.try(func(yield func(string) bool) { yield(text[:box] + letter + text[box+1:]) },
		func(reading *markdownReading) bool { return self.reads(reading, at, 1, []*PageRow{&wanted}, false) })
}

// Sets an item deeper into its list, or less deep, with what is in it.
func (self *Markdown) indent(id int64, isDeeper bool) (*TextEdit, error) {
	block, at := self.block(id)
	if block == nil {
		return nil, refused(RefusedGone)
	}
	row := block.row
	blocks := self.reading.blocks
	if !isListRow(row.Kind) || !strings.HasPrefix(block.sign, block.ownSign) {
		return nil, refused(RefusedKept)
	}
	last := at
	for last+1 < len(blocks) && blocks[last+1].row.Indent > row.Indent && blocks[last+1].row.Quote >= row.Quote {
		last += 1
	}
	parent := (*markdownBlock)(nil)
	hasChild := false
	for i := at - 1; i >= 0; i -= 1 {
		one := blocks[i]
		wanted := row.Indent
		if !isDeeper {
			wanted -= 1
		}
		if one.row.Quote != row.Quote || one.row.Indent < wanted || one.row.Indent == wanted && !isListRow(one.row.Kind) {
			break
		}
		if one.row.Indent == wanted && isListRow(one.row.Kind) {
			parent = one
			break
		}
		hasChild = hasChild || isListRow(one.row.Kind)
	}
	if parent == nil {
		return nil, refused(RefusedShape)
	}
	lines := strings.Split(self.reading.text[block.start:blocks[last].end], "\n")
	if isDeeper {
		pad := strings.Repeat(" ", len(parent.ownSign))
		for i, line := range lines {
			if len(line) >= len(block.ownOuter) && strings.TrimSpace(line) != "" {
				lines[i] = line[:len(block.ownOuter)] + pad + line[len(block.ownOuter):]
			}
		}
		if row.Kind == RowNumber && !hasChild {
			start := len(block.ownOuter) + len(pad)
			digits := start + len(lines[0][start:]) - len(strings.TrimLeft(lines[0][start:], " 0123456789"))
			spaces := start + len(lines[0][start:]) - len(strings.TrimLeft(lines[0][start:], " "))
			lines[0] = lines[0][:spaces] + "1" + lines[0][digits:]
		}
	} else {
		from, count := len(parent.ownOuter), len(block.ownOuter)-len(parent.ownOuter)
		for i, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if len(line) < from+count || strings.TrimSpace(line[from:from+count]) != "" {
				return nil, refused(RefusedShape)
			}
			lines[i] = line[:from] + line[from+count:]
		}
	}
	change := 1
	if !isDeeper {
		change = -1
	}
	return self.try(func(yield func(string) bool) {
		text := self.reading.text
		yield(text[:block.start] + strings.Join(lines, "\n") + text[blocks[last].end:])
	}, func(reading *markdownReading) bool {
		moved := []*PageRow{}
		for _, one := range blocks[at : last+1] {
			held := *one.row
			held.Indent += change
			moved = append(moved, &held)
		}
		return self.reads(reading, at, last+1-at, moved, true) && reading.blocks[at].row.Indent == row.Indent+change
	})
}

// The delete key at the start of a row.
func (self *Markdown) join(id int64) (*TextEdit, error) {
	if self.pending != nil && self.pending.id == id {
		before, _ := rowOf(self.rows, self.pending.afterId)
		if before == nil {
			return nil, nil
		}
		self.dropPending()
		self.focusId, self.focusAt = before.Id, len(before.Text)
		return nil, nil
	}
	block, at := self.block(id)
	if block == nil {
		return nil, refused(RefusedGone)
	}
	row := block.row
	if isListRow(row.Kind) && row.Indent > 0 {
		if edit, err := self.indent(id, false); err == nil {
			self.focusId, self.focusAt = id, 0
			return edit, nil
		}
	}
	if isListRow(row.Kind) || row.Kind == RowHeading {
		edit, err := self.setKind(id, RowText, 0)
		if err == nil && self.pending == nil {
			self.focusId, self.focusAt = id, 0
		}
		return edit, err
	}
	if row.Kind != RowText {
		return nil, refused(RefusedKept)
	}
	if self.pending != nil && self.pending.afterId == self.idAt(at-1) {
		self.dropPending()
		self.focusId, self.focusAt = id, 0
		return nil, nil
	}
	if at == 0 {
		return nil, nil
	}
	before := self.reading.blocks[at-1]
	if before.row.Kind == RowLine {
		edit, err := self.removeRow(before.row.Id)
		self.focusId, self.focusAt = id, 0
		return edit, err
	}
	if before.row.Kind != RowText && before.row.Kind != RowHeading && !isListRow(before.row.Kind) || !before.row.CanEdit {
		return nil, refused(RefusedKept)
	}
	joined := before.row.styled().joined(row.styled())
	pictures := map[string]string{}
	for _, one := range []*markdownBlock{before, block} {
		for target, source := range one.inline.pictures {
			pictures[target] = source
		}
	}
	place := len(before.row.Text)
	edit, err := self.try(func(yield func(string) bool) {
		text := self.reading.text
		end := before.start
		if count := len(before.lines); count > 0 {
			end += before.lines[count-1].end
		}
		if before.rest == block.rest || len(block.lines) == 1 {
			if !yield(text[:end] + text[block.start+block.lines[0].start:]) {
				return
			}
		}
		held := *before
		held.inline = &markdownInline{pictures: pictures}
		yield(text[:before.start] + held.whole(joined) + text[block.end:])
	}, func(reading *markdownReading) bool {
		return self.reads(reading, at-1, 2, []*PageRow{before.row.with(joined)}, false)
	})
	if err == nil {
		self.focusId, self.focusAt = self.idAt(at-1), place
	}
	return edit, err
}

func (self *Markdown) addRow(afterId int64, kind string, level int) (*TextEdit, error) {
	if self.pending == nil || self.pending.id != afterId {
		if row, _ := rowOf(self.rows, afterId); row == nil && afterId != 0 {
			return nil, refused(RefusedGone)
		}
		self.putPending(afterId, 0)
	}
	if kind == RowText {
		self.focusId = self.pending.id
		return nil, nil
	}
	if kind != RowTable && kind != RowLine && !canChangeKind(kind) || kind == RowHeading && (level < 1 || level > 6) {
		self.dropPending()
		return nil, refused(RefusedValue)
	}
	edit, err := self.materialize(kind, level, styled{})
	if err != nil {
		self.dropPending()
	}
	return edit, err
}

// Writes the empty row into the text as a row of kind.
func (self *Markdown) materialize(kind string, level int, text styled) (*TextEdit, error) {
	pending := *self.pending
	source := self.reading.text
	blocks := self.reading.blocks
	after, at := self.block(pending.afterId)
	prefix := ""
	if after != nil {
		prefix = after.quotePrefix()
	}
	wanted := &PageRow{Kind: kind, Text: text.text, Marks: text.marks}
	if after != nil {
		wanted.Quote = after.row.Quote
	}
	lines := ""
	switch kind {
	case RowTable:
		lines = prefix + "|  |  |\n" + prefix + "| --- | --- |\n" + prefix + "|  |  |"
		wanted.Cells = [][]PageCell{make([]PageCell, 2), make([]PageCell, 2)}
	case RowLine:
		lines = prefix + "---"
	default:
		if kind == RowHeading {
			wanted.Level = level
		}
		lines = self.linesOf(kind, level, prefix, self.signFor(kind, at, prefix, at), text, nil)
	}
	blank := "\n" + strings.TrimRight(prefix, " ")
	edit, err := self.try(func(yield func(string) bool) {
		if after == nil {
			start := 0
			if len(blocks) > 0 {
				start = blocks[0].start
			}
			if len(blocks) == 0 {
				yield(lines + "\n")
				return
			}
			yield(source[:start] + lines + "\n\n" + source[start:])
			return
		}
		for _, around := range [][2]string{{"\n", ""}, {blank + "\n", ""}, {blank + "\n", blank}} {
			if around[0] == "\n" && !(isListRow(kind) && after.row.Kind == kind) {
				continue
			}
			if !yield(source[:after.end] + around[0] + lines + around[1] + source[after.end:]) {
				return
			}
		}
	}, func(reading *markdownReading) bool { return self.reads(reading, at+1, 0, []*PageRow{wanted}, true) })
	if err != nil {
		return nil, err
	}
	// the row goes on under the id that it was shown by
	row := *self.reading.blocks[at+1].row
	row.Id = pending.id
	self.reading.blocks[at+1].row = &row
	self.show()
	self.focusId, self.focusAt = pending.id, len(text.text)
	return edit, nil
}

// The first letters in an empty row.
func (self *Markdown) writePending(typed string) (*TextEdit, error) {
	id := self.pending.id
	first, rest, isLonger := strings.Cut(typed, "\n")
	if first == "" {
		if !isLonger || strings.Trim(rest, "\n") == "" {
			return nil, nil
		}
		return self.writePending(strings.TrimLeft(rest, "\n"))
	}
	before := self.reading.text
	where := place{id: id}
	typing := self.typing
	text := strings.ReplaceAll(first, "\u2028", "\n")
	expected := self.withTyping(styled{text: text}, where, 0, 0, text)
	if strings.TrimSpace(text) == "" {
		// a space alone is nothing in Markdown: the row stays empty
		return nil, refused(RefusedValue)
	}
	expected = expected.part(len(text)-len(strings.TrimLeft(text, " \n")), len(text))
	if _, err := self.materialize(RowText, 0, expected); err != nil {
		return nil, err
	}
	self.keepTyping(typing, where, expected, 0, 0, text)
	if isLonger {
		if _, err := self.edit(&Step{Op: OpText, Id: id, Start: len(expected.text), End: len(expected.text), Text: "\n" + rest}); err != nil {
			return nil, err
		}
	}
	return textEditOf(before, self.reading.text), nil
}

func (self *Markdown) removeRow(id int64) (*TextEdit, error) {
	if self.pending != nil && self.pending.id == id {
		self.dropPending()
		return nil, nil
	}
	block, at := self.block(id)
	if block == nil {
		return nil, refused(RefusedGone)
	}
	text := self.reading.text
	isBlank := func(line string) bool { return strings.Trim(line, " \t>") == "" }
	start, end := block.start, min(block.end+1, len(text))
	after := end
	for after < len(text) {
		next := strings.IndexByte(text[after:], '\n')
		if next < 0 {
			next = len(text) - after - 1
		}
		if !isBlank(text[after : after+next]) {
			break
		}
		after += next + 1
	}
	before := start
	if at == len(self.reading.blocks)-1 && at > 0 {
		before = min(self.reading.blocks[at-1].end+1, start)
	}
	for _, isLoose := range []bool{false, true} {
		edit, err := self.try(func(yield func(string) bool) {
			for _, cut := range slices.Compact([]markdownLine{{before, after}, {start, after}, {start, end}, {before, end}}) {
				if !yield(text[:cut.start] + text[cut.end:]) {
					return
				}
			}
		}, func(reading *markdownReading) bool { return self.reads(reading, at, 1, nil, isLoose) })
		if err == nil || isLoose {
			return edit, err
		}
	}
	return nil, refused(RefusedKept)
}
