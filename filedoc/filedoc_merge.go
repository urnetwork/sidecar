package filedoc

// filedoc_merge.go -- two people changed one file. What one of them did here, whose steps are known, is made again on
// the other's file, where every place that it touches is still what it was. Anything less sure isn't merged: the person
// is asked then. So nothing that the other one changed is lost, also what isn't shown here.

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// base with steps is one file, theirs the other; both came from base. ok is false where they can't be joined.
func Merge(name string, base []byte, steps []byte, theirs []byte, limits *Limits) (merged []byte, ok bool) {
	defer func() {
		if fault := recover(); fault != nil {
			mended(fault)
			merged, ok = nil, false
		}
	}()
	kind := KindOf(name, base)
	if kind != KindOf(name, theirs) || kind != KindWorkbook && kind != KindWord && kind != KindPdf {
		return nil, false
	}
	files := [3]File{}
	for i, content := range [][]byte{base, base, theirs} {
		file, err := Open(name, content, limits)
		if err != nil {
			return nil, false
		}
		files[i] = file
	}
	if Replay(files[1], steps, limits) != nil {
		return nil, false
	}
	var held []*Step
	if json.Unmarshal(steps, &held) != nil {
		return nil, false
	}
	switch other := files[2].(type) {
	case *Workbook:
		ok = mergeWorkbook(files[0].(*Workbook), files[1].(*Workbook), other, held)
	case *WordDocument:
		ok = mergeWord(files[0].(*WordDocument), files[1].(*WordDocument), other)
	case *PdfDocument:
		ok = mergePdf(files[0].(*PdfDocument), files[1].(*PdfDocument), other)
	}
	if !ok {
		return nil, false
	}
	content, err := files[2].Content()
	if err != nil {
		return nil, false
	}
	return content, true
}

func mergeWorkbook(base *Workbook, mine *Workbook, theirs *Workbook, steps []*Step) bool {
	touched := map[int]map[[2]int]bool{}
	for _, step := range steps {
		rows, columns := 1, 1
		switch step.Op {
		case OpCell:
		case OpCells:
			cells := splitCells(step.Text)
			rows = len(cells)
			for _, row := range cells {
				columns = max(columns, len(row))
			}
		case OpClear:
			rows, columns = step.Rows, step.Columns
			height, width := mine.Size(step.Sheet)
			before, wide := base.Size(step.Sheet)
			rows, columns = min(rows, max(height, before)-step.Row), min(columns, max(width, wide)-step.Column)
		default:
			// rows, columns and sheets move what the other one changed
			return false
		}
		if touched[step.Sheet] == nil {
			touched[step.Sheet] = map[[2]int]bool{}
		}
		if rows*columns > mine.limits.CellCount {
			return false
		}
		for i := range max(rows, 0) {
			for j := range max(columns, 0) {
				touched[step.Sheet][[2]int{step.Row + i, step.Column + j}] = true
			}
		}
	}
	for id, places := range touched {
		one, other := base.sheet(id), theirs.sheet(id)
		if one == nil || other == nil || one.name != other.name || !isSamePlaced(base, theirs, id) {
			return false
		}
		ordered := [][2]int{}
		for at := range places {
			ordered = append(ordered, at)
		}
		slices.SortFunc(ordered, func(a [2]int, b [2]int) int {
			if a[0] != b[0] {
				return a[0] - b[0]
			}
			return a[1] - b[1]
		})
		for _, at := range ordered {
			was, _ := base.Input(id, at[0], at[1])
			wanted, _ := mine.Input(id, at[0], at[1])
			held, _ := theirs.Input(id, at[0], at[1])
			if held == wanted || was == wanted {
				continue
			}
			if held != was || theirs.Do(&Step{Op: OpCell, Sheet: id, Row: at[0], Column: at[1], Text: wanted}) != nil {
				return false
			}
			if got, _ := theirs.Input(id, at[0], at[1]); got != wanted {
				return false
			}
		}
	}
	return true
}

// Whether a sheet's rows and columns stand where they stood: none that is still there is somewhere else.
func isSamePlaced(base *Workbook, theirs *Workbook, id int) bool {
	lines := func(file *Workbook, isColumn bool) map[int]string {
		held := map[int]*strings.Builder{}
		file.sheet(id).eachCell(func(row *sheetRow, cell *sheetCell) {
			at, across := int(row.index), int(cell.column)
			// the results are left out: a formula gives another when what it reads changed
			input, _ := file.Input(id, at, across)
			if isColumn {
				at, across = across, at
			}
			if input != "" {
				if held[at] == nil {
					held[at] = &strings.Builder{}
				}
				fmt.Fprintf(held[at], "%d:%q ", across, input)
			}
		})
		out := map[int]string{}
		for at, one := range held {
			out[at] = one.String()
		}
		return out
	}
	for _, isColumn := range []bool{false, true} {
		one, two := lines(base, isColumn), lines(theirs, isColumn)
		places := map[string]int{}
		for at, line := range two {
			if _, isTwice := places[line]; isTwice {
				at = -1
			}
			places[line] = at
		}
		count, same := 0, 0
		for at, line := range one {
			count += 1
			if two[at] == line {
				same += 1
			} else if place, ok := places[line]; ok && place != at {
				return false
			}
		}
		if !isColumn && count > 0 && same == 0 {
			// nothing says that a row is the one it was
			return false
		}
	}
	return true
}

func linesOfRows(document *WordDocument) []*lineRow {
	lines := []string{}
	for _, row := range document.Rows() {
		lines = append(lines, rowLines(row)...)
	}
	return readRowLines(lines)
}

func mergeWord(base *WordDocument, mine *WordDocument, theirs *WordDocument) bool {
	was, one, two := linesOfRows(base), linesOfRows(mine), linesOfRows(theirs)
	if len(was) != len(base.Rows()) || len(one) != len(mine.Rows()) || len(two) != len(theirs.Rows()) {
		return false
	}
	keys := func(rows []*lineRow) []string {
		out := []string{}
		for _, row := range rows {
			out = append(out, row.key())
		}
		return out
	}
	// for each row of base where it is in the other, -1 for one that was changed or is gone
	placesIn := func(other []*lineRow) []int {
		places := make([]int, len(was)+1)
		for i := range places {
			places[i] = -1
		}
		for _, pair := range sameRows(keys(was), keys(other)) {
			places[pair[0]] = pair[1]
		}
		places[len(was)] = len(other)
		return places
	}
	inMine, inTheirs := placesIn(one), placesIn(two)
	merged := []*lineRow{}
	atMine, atTheirs := 0, 0
	start := 0
	for i := 0; i <= len(was); i += 1 {
		if inMine[i] < 0 || inTheirs[i] < 0 {
			continue
		}
		// between two rows that both still have, only one of them may have changed something
		before, left, right := keys(was[start:i]), one[atMine:inMine[i]], two[atTheirs:inTheirs[i]]
		switch {
		case slices.Equal(before, keys(left)), slices.Equal(keys(left), keys(right)):
			merged = append(merged, right...)
		case slices.Equal(before, keys(right)):
			merged = append(merged, left...)
		default:
			joined, ok := joinRows(was[start:i], left, right)
			if !ok {
				return false
			}
			merged = append(merged, joined...)
		}
		if i < len(was) {
			merged = append(merged, two[inTheirs[i]])
		}
		start, atMine, atTheirs = i+1, inMine[i]+1, inTheirs[i]+1
	}
	return theirs.withRows(two, merged) == nil
}

// Rows next to each other that two people changed. Where none came or went, each of them stands in its place, and only one
// of the two may have changed it.
func joinRows(was []*lineRow, mine []*lineRow, theirs []*lineRow) ([]*lineRow, bool) {
	if len(mine) != len(was) || len(theirs) != len(was) {
		return nil, false
	}
	joined := []*lineRow{}
	for i, row := range was {
		switch before := row.key(); {
		case before == mine[i].key(), mine[i].key() == theirs[i].key():
			joined = append(joined, theirs[i])
		case before == theirs[i].key():
			joined = append(joined, mine[i])
		default:
			return nil, false
		}
	}
	return joined, true
}

func mergePdf(base *PdfDocument, mine *PdfDocument, theirs *PdfDocument) bool {
	if len(base.pages) != len(theirs.pages) {
		return false
	}
	for i, page := range base.pages {
		if page.matrix() != theirs.pages[i].matrix() {
			return false
		}
	}
	for name, held := range mine.state.filled {
		was, now := base.names[name], theirs.names[name]
		if now == nil || now.kind != was.kind || now.value != was.value && now.value != was.valueOf(held.text) {
			return false
		}
		if theirs.Do(&Step{Op: OpField, Name: name, Text: held.text, Drawn: held.drawn}) != nil {
			return false
		}
	}
	for _, one := range mine.state.added {
		if theirs.Do(one.step) != nil {
			return false
		}
	}
	return true
}
