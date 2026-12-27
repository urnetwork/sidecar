package filedoc

// page_rows.go -- a selection that goes over several rows of a page: its text for the clipboard, and another text in its
// place. A row that isn't text is in it as a whole: place 0 is before it, and any other after it.

import (
	"strings"
)

// Whether a selection can begin or end inside of the row's text.
func (self *PageRow) isWritten() bool {
	switch self.Kind {
	case RowText, RowHeading, RowBullet, RowNumber, RowCheck:
		return true
	}
	return false
}

// A selection with its first place first.
type rowSelection struct {
	first, last   *PageRow
	firstAt, from int
	lastAt, to    int
}

// What a step's two places select, false where a row is gone or a place is none.
func selectedRows(rows []*PageRow, step *Step) (*rowSelection, bool) {
	first, firstAt := rowOf(rows, step.Id)
	last, lastAt := rowOf(rows, step.To)
	if first == nil || last == nil {
		return nil, false
	}
	held := &rowSelection{first: first, firstAt: firstAt, from: step.Start, last: last, lastAt: lastAt, to: step.End}
	if lastAt < firstAt || lastAt == firstAt && step.End < step.Start {
		held = &rowSelection{first: last, firstAt: lastAt, from: step.End, last: first, lastAt: firstAt, to: step.Start}
	}
	for _, one := range []struct {
		row *PageRow
		at  int
	}{{held.first, held.from}, {held.last, held.to}} {
		if one.at < 0 || one.row.isWritten() && !one.row.styled().fits(one.at, one.at) {
			return nil, false
		}
	}
	return held, true
}

// The text of a selection for the clipboard: a row a line, and a table's cells apart by tabs.
func CopyRows(rows []*PageRow, step *Step) string {
	held, ok := selectedRows(rows, step)
	if !ok {
		return ""
	}
	lines := []string{}
	for i := held.firstAt; i <= held.lastAt; i += 1 {
		row := rows[i]
		from, to := 0, len(row.Text)
		if i == held.firstAt {
			from = held.from
		}
		if i == held.lastAt {
			to = held.to
		}
		if !row.isWritten() {
			if i == held.firstAt && held.from > 0 || i == held.lastAt && held.to == 0 {
				continue
			}
			from, to = 0, len(row.Text)
		}
		text := row.Text[from:max(from, to)]
		switch row.Kind {
		case RowTable:
			cells := [][]string{}
			for _, line := range row.Cells {
				texts := []string{}
				for _, cell := range line {
					texts = append(texts, strings.ReplaceAll(cell.Text, Object, ""))
				}
				cells = append(cells, texts)
			}
			text = joinCells(cells)
		case RowPicture:
			text = row.Words
		case RowKept:
			continue
		}
		lines = append(lines, strings.ReplaceAll(text, Object, ""))
	}
	return strings.Join(lines, "\n")
}

// What a page can do of a selection's change. Each act answers as the page's Do for its step.
type rowActs struct {
	rows  func() []*PageRow
	focus func() (int64, int)
	do    func(step *Step) error
}

// Puts text in the place of a selection, by acts that the page has. What was done of it before an error is the caller's
// to take back. The first row's kind stays, and the last row's rest stands after the text.
func (self *rowActs) replace(step *Step) (id int64, at int, err error) {
	held, ok := selectedRows(self.rows(), step)
	if !ok {
		return 0, 0, refused(RefusedGone)
	}
	first, last := held.first, held.last
	if first == last {
		if first.isWritten() {
			err := self.do(&Step{Op: OpText, Id: first.Id, Start: held.from, End: held.to, Text: step.Text})
			id, at = self.focus()
			return id, at, err
		}
		if held.from == held.to || held.from > 0 {
			return 0, 0, refused(RefusedKept)
		}
	}
	// A row may get another id when one beside it goes, so rows are named by where they stand
	at0, count := held.firstAt, held.lastAt-held.firstAt
	rowAt := func(place int) *PageRow {
		if rows := self.rows(); place < len(rows) {
			return rows[place]
		}
		return &PageRow{}
	}
	remove := func(place int) error {
		if rowAt(place).Kind == RowKept {
			return refused(RefusedKept)
		}
		return self.do(&Step{Op: OpRemoveRow, Id: rowAt(place).Id})
	}
	isFirst, isLast := first.isWritten(), last.isWritten()
	// the last row keeps what stands after the selection
	rest := styled{}
	isLastGone := false
	if first != last {
		if isLast {
			if last.styled().touchesKept(0, held.to) {
				return 0, 0, refused(RefusedKept)
			}
			rest = last.styled().part(held.to, len(last.Text))
		}
		if isLastGone = isLast && rest.text == "" && isFirst || !isLast && held.to > 0; isLastGone {
			err = remove(at0 + count)
		} else if isLast && held.to > 0 {
			err = self.do(&Step{Op: OpText, Id: last.Id, Start: 0, End: held.to})
		}
		if err != nil {
			return 0, 0, err
		}
	}
	for i := count - 1; i > 0; i -= 1 {
		if err := remove(at0 + i); err != nil {
			return 0, 0, err
		}
	}
	write := func(place int, from int, to int) (int64, int, error) {
		err := self.do(&Step{Op: OpText, Id: rowAt(place).Id, Start: from, End: to, Text: step.Text})
		id, at := self.focus()
		return id, at, err
	}
	if isFirst {
		if !isLast || rest.text == "" {
			return write(at0, held.from, len(first.Text))
		}
		if held.from > 0 || step.Text != "" {
			if id, at, err = write(at0, held.from, len(first.Text)); err != nil {
				return 0, 0, err
			}
			return self.join(id, at, rest)
		}
		// nothing is left of the first: the last takes its place and is what it was
		if err := remove(at0); err != nil {
			return 0, 0, err
		}
		if row := rowAt(at0); row.Kind != first.Kind || row.Level != first.Level {
			if err := self.do(&Step{Op: OpKind, Id: row.Id, Kind: first.Kind, Level: first.Level}); err != nil {
				return 0, 0, err
			}
		}
		return rowAt(at0).Id, 0, nil
	}
	if held.from == 0 {
		if err := remove(at0); err != nil {
			return 0, 0, err
		}
		at0 -= 1
	}
	if isLast {
		if step.Text == "" {
			return rowAt(at0 + 1).Id, 0, nil
		}
		return write(at0+1, 0, 0)
	}
	// only rows that aren't text: the text gets a row of its own
	if at0 >= 0 {
		id = rowAt(at0).Id
	}
	if step.Text == "" && len(self.rows()) > 0 {
		return id, 0, nil
	}
	if err := self.do(&Step{Op: OpAddRow, Id: id, Kind: RowText}); err != nil {
		return 0, 0, err
	}
	id, at = self.focus()
	if step.Text != "" {
		err = self.do(&Step{Op: OpText, Id: id, Start: at, End: at, Text: step.Text})
		id, at = self.focus()
	}
	return id, at, err
}

// Joins the row after id, which has rest, to id, whose text ends at at. A text may lose the spaces at its edges on the
// way: they are put in again.
func (self *rowActs) join(id int64, at int, rest styled) (int64, int, error) {
	before, place := rowOf(self.rows(), id)
	if before == nil {
		return 0, 0, refused(RefusedKept)
	}
	head := before.Text[:min(at, len(before.Text))]
	// an item deep in a list comes out of it by steps
	for left, size := 24, len(self.rows()); len(self.rows()) == size; left -= 1 {
		if left == 0 || place+1 >= size {
			return 0, 0, refused(RefusedKept)
		}
		if err := self.do(&Step{Op: OpJoin, Id: self.rows()[place+1].Id}); err != nil {
			return 0, 0, err
		}
	}
	row := self.rows()[place]
	id = row.Id
	if wanted := head + rest.text; row.Text != wanted {
		start := len(strings.TrimRight(head, " "))
		end := len(row.Text) - len(strings.TrimLeft(rest.text, " "))
		spaces := wanted[start : len(wanted)-len(strings.TrimLeft(rest.text, " "))]
		if start > end || strings.Trim(row.Text[start:end], " ") != "" || strings.Trim(spaces, " ") != "" {
			return 0, 0, refused(RefusedKept)
		}
		if err := self.do(&Step{Op: OpText, Id: id, Start: start, End: end, Text: spaces}); err != nil {
			return 0, 0, err
		}
		if row, _ = rowOf(self.rows(), id); row == nil || row.Text != wanted {
			return 0, 0, refused(RefusedKept)
		}
	}
	return id, at, nil
}

// Puts a text in the place of a selection over several rows: one edit of the editor's text.
func (self *Markdown) replaceRows(step *Step) (*TextEdit, error) {
	before, kept := self.reading, *self
	acts := &rowActs{rows: self.Rows, focus: self.Focus, do: func(step *Step) error {
		_, err := self.Do(step)
		return err
	}}
	id, at, err := acts.replace(step)
	if err != nil {
		again := func() {
			revision := self.revision
			*self = kept
			self.revision = revision + 1
			self.show()
		}
		again()
		if id, at, err = self.joinLines(step); err != nil {
			again()
			return nil, err
		}
	}
	self.focusId, self.focusAt = id, at
	return textEditOf(before.text, self.reading.text), nil
}

// The same where the rows can't go one by one, since what is in a list depends on the row before it: the lines of all of
// them are written anew as one row, and what stood in the last one's item comes out with it.
func (self *Markdown) joinLines(step *Step) (int64, int, error) {
	held, ok := selectedRows(self.Rows(), step)
	if !ok || !held.first.isWritten() || !held.last.isWritten() || held.first == held.last {
		return 0, 0, refused(RefusedKept)
	}
	first, at := self.block(held.first.Id)
	last, lastAt := self.block(held.last.Id)
	if first == nil || last == nil || first.inline == nil || last.inline == nil || held.first.styled().touchesKept(held.from, len(held.first.Text)) || held.last.styled().touchesKept(0, held.to) {
		return 0, 0, refused(RefusedKept)
	}
	joined := first.row.styled().part(0, held.from).joined(last.row.styled().part(held.to, len(last.row.Text)))
	pictures := map[string]string{}
	for _, one := range []*markdownBlock{first, last} {
		for target, source := range one.inline.pictures {
			pictures[target] = source
		}
	}
	written := *first
	written.inline = &markdownInline{pictures: pictures}
	text, blocks := self.reading.text, self.reading.blocks
	inside := lastAt
	for inside+1 < len(blocks) && blocks[inside+1].row.Indent > first.row.Indent {
		inside += 1
	}
	if _, err := self.try(func(yield func(string) bool) {
		start := text[:first.start] + written.whole(joined.trimmed())
		if !yield(start + text[last.end:]) {
			return
		}
		for less := len(last.rest) - len(first.rest); less > 0; less -= 1 {
			lines := strings.Split(text[last.end:blocks[inside].end], "\n")
			for i, line := range lines {
				lines[i] = line[min(less, len(line)-len(strings.TrimLeft(line, " "))):]
			}
			if !yield(start + strings.Join(lines, "\n") + text[blocks[inside].end:]) {
				return
			}
		}
	}, func(reading *markdownReading) bool {
		return self.reads(reading, at, lastAt+1-at, []*PageRow{first.row.with(joined.trimmed())}, true)
	}); err != nil {
		return 0, 0, err
	}
	id := self.idAt(at)
	if step.Text == "" {
		return id, min(held.from, len(joined.trimmed().text)), nil
	}
	if _, err := self.edit(&Step{Op: OpText, Id: id, Start: held.from, End: held.from, Text: step.Text}); err != nil {
		return 0, 0, err
	}
	return self.focusId, self.focusAt, nil
}
