package calc

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Texts without letter case, as Excel puts them in order. Two that differ only by it keep one order.
func compareTexts(x string, y string) int {
	fold := func(text string) string { return strings.Map(unicode.ToLower, text) }
	return cmp.Compare(fold(x), fold(y))
}

// One group of the table's rows.
type rowGroup struct {
	keys []string
	rows []int
}

// Parts the sheet's rows by the texts of some columns, in the order of the groups.
func (self *run) groups(evaluator *evaluator, by []group) ([]*rowGroup, error) {
	keyGroups, made := map[string]*rowGroup{}, []*rowGroup{}
	reckoned := make([]operand, len(by))
	for i, one := range by {
		if one.node == nil {
			continue
		}
		reckoned[i] = evaluator.evaluate(one.node)
		if cells := reckoned[i].cells; cells == nil || cells.isCell || cells.width != 1 || len(cells.values) != len(evaluator.rows) {
			return nil, refuse("%s isn't one value for each row, which groups are made by", one.title)
		}
	}
	for i, at := range evaluator.rows {
		row, keys := self.sheet.rows[at], []string{}
		for j, one := range by {
			switch {
			case one.node != nil:
				value := reckoned[j].cells.values[i]
				if value.kind == valueFailure {
					return nil, value.failure
				}
				keys = append(keys, value.show(self.settings))
			case one.column < 0:
				keys = append(keys, row.table.name)
			default:
				key := self.sheet.cell(self.sheet.columns[one.column], row)
				// one day is one group, however each file writes it
				keys = append(keys, cmp.Or(plainDay(key), key))
			}
		}
		key := strings.Join(keys, "\x00")
		if keyGroups[key] == nil {
			keyGroups[key] = &rowGroup{keys: keys}
			made = append(made, keyGroups[key])
		}
		keyGroups[key].rows = append(keyGroups[key].rows, at)
	}
	slices.SortStableFunc(made, func(x *rowGroup, y *rowGroup) int {
		for i := range x.keys {
			if order := compareKeys(x.keys[i], y.keys[i]); order != 0 {
				return order
			}
		}
		return 0
	})
	return made, nil
}

func compareKeys(x string, y string) int {
	one, isOne := readCell(x)
	two, isTwo := readCell(y)
	if isOne && isTwo && one.point.ok && two.point.ok {
		if order := one.point.number.Compare(two.point.number); order != 0 {
			return order
		}
	}
	return cmp.Or(compareTexts(x, y), cmp.Compare(x, y))
}

// What a call answers, all of it. The plain answer is a part of it.
type answerJson struct {
	Expression string `json:"expression"`
	// The one result, as text so that it stays exact.
	Value *string `json:"value,omitempty"`
	// Several results, or those of groups: a table.
	Columns []string   `json:"columns,omitempty"`
	Rows    [][]string `json:"rows,omitempty"`
	// Some result is rounded to 15 digits.
	About bool `json:"about,omitempty"`
	// The tables that were read, each with its rows.
	Files []fileJson `json:"files,omitempty"`
	// The columns that were reckoned with.
	Used []columnJson `json:"used,omitempty"`
	// Cells that hold no number and were passed over.
	LeftOut []cellJson `json:"left_out,omitempty"`
	Notes   []string   `json:"notes,omitempty"`
}

type fileJson struct {
	Path     string `json:"path,omitempty"`
	ReadAs   string `json:"read_as"`
	Header   bool   `json:"header"`
	Rows     int    `json:"rows"`
	FirstDay string `json:"first_day,omitempty"`
	LastDay  string `json:"last_day,omitempty"`
}

type columnJson struct {
	Letter string `json:"letter"`
	Name   string `json:"name,omitempty"`
}

type cellJson struct {
	Cell string `json:"cell"`
	Text string `json:"text"`
}

func (self *run) answer(ctx context.Context, text string, statements []*statement) error {
	facts := newFacts()
	evaluator := &evaluator{ctx: ctx, text: text, settings: self.settings, sheet: self.sheet, scale: -1, variables: map[string]operand{}, facts: facts, now: self.args.Now, zoneText: self.args.ZoneText}
	if evaluator.now == nil {
		evaluator.now = time.Now
	}
	if self.sheet != nil {
		for at := range self.sheet.rows {
			evaluator.rows = append(evaluator.rows, at)
		}
	}
	all := evaluator.rows
	made := &answerJson{Expression: text}
	lines, last := []string{}, (*statement)(nil)
	show := func(one value) string {
		made.About = made.About || one.about && one.kind == valueNumber
		return one.show(self.settings)
	}
	asked := 0
	for _, one := range statements {
		if one.sets == "" {
			asked += 1
		}
	}
	for _, one := range statements {
		by := one.by
		if one.sets == "" && len(by) == 0 {
			for _, name := range self.options.by {
				column, err := self.sheet.group(name)
				if err != nil {
					return err
				}
				by = append(by, column)
			}
		}
		if one.sets != "" {
			result := evaluator.evaluate(one.results[0])
			if result.cells == nil && result.kind == valueFailure {
				return result.failure
			}
			if one.sets == "scale" {
				number, ok := result.asNumber()
				scale := number.number
				if !ok || scale.Sign() < 0 || !scale.To(0).Value.IsInt64() || int64(self.settings.DigitCount) < scale.To(0).Value.Int64() {
					return refuse("scale is how many places a division has, from 0 to %d", self.settings.DigitCount)
				}
				evaluator.scale = int(scale.To(0).Value.Int64())
			} else {
				evaluator.variables[one.sets] = result
			}
			last = one
			if 0 < asked {
				continue
			}
		}
		if err := evaluator.keep(one, all); err != nil {
			return err
		}
		titles, isNamed := []string{}, true
		for i, result := range one.results {
			title := evaluator.source(result)
			if i < len(one.as) && one.as[i] != "" {
				title = one.as[i]
			} else if self.options.as != "" && len(one.results) == 1 {
				title = self.options.as
			} else {
				isNamed = false
			}
			titles = append(titles, title)
		}
		if len(by) != 0 {
			for at := len(by) - 1; 0 <= at; at-- {
				title := "file"
				if by[at].node != nil {
					title = by[at].title
				} else if 0 <= by[at].column {
					title = self.sheet.heading(by[at].column)
				}
				titles = slices.Insert(titles, 0, title)
			}
			made.Columns, made.Rows = titles, [][]string{}
			groups, err := self.groups(evaluator, by)
			if err != nil {
				return err
			}
			for _, group := range groups {
				evaluator.rows = group.rows
				row := slices.Clone(group.keys)
				for _, result := range one.results {
					cell := evaluator.evaluate(result)
					if cell.cells != nil && !cell.cells.isCell {
						return refuse("%s has a value for each row. A group wants one, as sum(%s) is", evaluator.source(result), evaluator.source(result))
					}
					if cell.kind == valueFailure {
						if cell.failure.code == failureUnclear {
							return cell.failure
						}
						addOnce(&made.Notes, fmt.Sprintf("%s: %s", shorten(strings.Join(group.keys, ", "), self.settings), cell.failure.text))
					}
					row = append(row, show(cell.value))
				}
				made.Rows = append(made.Rows, row)
				if ctx.Err() != nil {
					return fmt.Errorf("it takes longer than %s", self.settings.Timeout)
				}
			}
			lines = append(lines, tableText(titles, made.Rows))
			made.Notes = append(made.Notes, self.alikeGroups(made.Rows, len(by))...)
			continue
		}
		if rows, ok, err := self.eachRow(evaluator, one, made, isNamed, show); err != nil {
			return err
		} else if ok {
			if isNamed {
				titles = append(self.titles(), titles...)
			}
			made.Columns, made.Rows = titles, rows
			lines = append(lines, tableText(titles, rows))
			continue
		}
		results := []string{}
		for _, result := range one.results {
			cell := evaluator.evaluate(result)
			switch {
			case cell.cells != nil && !cell.cells.isCell:
				if len(one.results) != 1 {
					return refuse("%s has a value for each row, and another result has one alone. Ask for them apart", evaluator.source(result))
				}
				texts := []string{}
				for i, one := range cell.cells.values {
					texts = append(texts, show(one))
					if one.kind == valueFailure {
						if one.failure.code == failureUnclear {
							return one.failure
						}
						addOnce(&made.Notes, one.failure.text)
					}
					if (i+1)%cell.cells.width == 0 {
						results = append(results, strings.TrimSuffix(tableText(texts, nil), "\n"))
						made.Rows = append(made.Rows, texts)
						texts = []string{}
					}
				}
			case cell.kind == valueFailure:
				return cell.failure
			default:
				results = append(results, show(cell.value))
			}
		}
		switch {
		case made.Rows != nil:
			lines = append(lines, strings.Join(results, "\n")+"\n")
		case 1 < len(results) && self.sheet != nil:
			made.Columns, made.Rows = titles, [][]string{results}
			lines = append(lines, tableText(titles, made.Rows))
		default:
			lines = append(lines, strings.Join(results, "\n")+"\n")
			if asked < 2 && len(results) == 1 {
				made.Value = &results[0]
			}
		}
	}
	if last != nil && len(lines) == 0 {
		return refuse("the expression sets a name and asks for nothing")
	}
	if ctx.Err() != nil {
		return fmt.Errorf("it takes longer than %s", self.settings.Timeout)
	}
	notes := self.tell(made, facts)
	if self.options.isJson {
		if made.Value == nil && made.Rows == nil {
			made.Rows = [][]string{}
			for line := range strings.SplitSeq(strings.TrimSpace(strings.Join(lines, "")), "\n") {
				made.Rows = append(made.Rows, []string{line})
			}
		}
		encoder := json.NewEncoder(self.args.Stdout)
		encoder.SetEscapeHTML(false)
		return encoder.Encode(made)
	}
	if _, err := io.WriteString(self.args.Stdout, strings.Join(lines, "")); err != nil {
		return err
	}
	self.tellPrinted(made, lines)
	name := cmp.Or(self.args.Name, "ur calc")
	for _, note := range notes {
		fmt.Fprintf(self.args.Stderr, "%s: %s\n", name, note)
	}
	return nil
}

// The table's columns, by header or letter.
func (self *run) titles() []string {
	made := []string{}
	for at := range self.sheet.columns {
		made = append(made, self.sheet.heading(at))
	}
	return made
}

// Results that have a value for each row make a table: of these alone, or with a name for each, of the table's own columns with
// these after them. ok is false for any other results, and for a single one without a name, whose values are the answer.
func (self *run) eachRow(evaluator *evaluator, one *statement, made *answerJson, isNamed bool, show func(one value) string) (rows [][]string, ok bool, err error) {
	if self.sheet == nil || len(one.results) == 1 && !isNamed {
		return nil, false, nil
	}
	columns := [][]value{}
	for _, result := range one.results {
		cells := evaluator.evaluate(result).cells
		if cells == nil || cells.isCell || cells.width != 1 || len(cells.values) != len(evaluator.rows) {
			return nil, false, nil
		}
		columns = append(columns, cells.values)
	}
	rows = make([][]string, len(evaluator.rows))
	for i, at := range evaluator.rows {
		if isNamed {
			for _, column := range self.sheet.columns {
				rows[i] = append(rows[i], self.sheet.cell(column, self.sheet.rows[at]))
			}
		}
		for j, values := range columns {
			value := values[i]
			text := show(value)
			if value.kind == valueFailure {
				if value.failure.code == failureUnclear {
					return nil, false, value.failure
				}
				addOnce(&made.Notes, value.failure.text)
			} else if region := one.results[j].region; region != nil && value.kind == valueNumber {
				// a column that is only copied keeps how it is written
				text = self.sheet.cell(self.sheet.columns[region.columns[0]], self.sheet.rows[at])
			}
			rows[i] = append(rows[i], text)
		}
	}
	return rows, true, nil
}

// Groups that a person would take for one: the same but for letter case.
func (self *run) alikeGroups(rows [][]string, count int) []string {
	keySpelling, notes := map[string]string{}, []string{}
	for _, row := range rows {
		key := strings.Join(row[:count], ", ")
		lower := strings.ToLower(strings.Join(strings.Fields(key), " "))
		if other, ok := keySpelling[lower]; ok {
			notes = append(notes, fmt.Sprintf("%q and %q are two groups", other, key))
		}
		keySpelling[lower] = key
	}
	return notes[:min(len(notes), self.settings.NamedCount)]
}

// Rows as a CSV, with quotes where a cell needs them.
func tableText(header []string, rows [][]string) string {
	out := bytes.Buffer{}
	for _, row := range append([][]string{header}, rows...) {
		for i, cell := range row {
			if i != 0 {
				out.WriteByte(',')
			}
			if strings.ContainsAny(cell, ",\"\n\r") || strings.TrimSpace(cell) != cell {
				cell = `"` + strings.ReplaceAll(cell, `"`, `""`) + `"`
			}
			out.WriteString(cell)
		}
		out.WriteByte('\n')
	}
	return out.String()
}

// Fills in what was read and passed over, and answers the notes that a plain answer comes with: those that bear on what
// the number means.
func (self *run) tell(made *answerJson, facts *facts) []string {
	if self.sheet == nil {
		made.Notes = append(slices.Clone(facts.told), made.Notes...)
		return made.Notes
	}
	sheet, notes := self.sheet, []string{}
	parts := []string{}
	for _, one := range sheet.tables {
		first, last := self.days(one)
		made.Files = append(made.Files, fileJson{Path: one.name, ReadAs: one.format, Header: one.header != nil, Rows: len(one.rows), FirstDay: first, LastDay: last})
		text := fmt.Sprintf("%s has %s", one.shownName(), counted(len(one.rows), "row"))
		if first != "" {
			if text += ", " + first; last != first {
				text += " to " + last
			}
		}
		parts = append(parts, text)
		notes = append(notes, one.notes...)
		if one.unsure && one.header != nil {
			notes = append(notes, fmt.Sprintf("row %d (%s) was taken for the header%s. If it isn't, say --no-header", one.headerRow, shorten(strings.Join(one.header, " | "), self.settings), one.in()))
		} else if one.unsure {
			notes = append(notes, fmt.Sprintf("row %d (%s) was taken for a row like the others%s. If it is the header, say --header", one.rows[0].number,
				shorten(strings.Join(one.rows[0].cells, " | "), self.settings), one.in()))
		}
	}
	if 1 < len(parts) {
		notes = append([]string{fmt.Sprintf("%d files as one table: %s", len(parts), strings.Join(parts, "; "))}, notes...)
	}
	for at := range sheet.columns {
		if facts.columns[at] {
			made.Used = append(made.Used, columnJson{Letter: letterOf(at), Name: sheet.columns[at].name})
		}
	}
	left := [][2]int{}
	for place := range facts.leftOut {
		left = append(left, place)
	}
	slices.SortFunc(left, func(x [2]int, y [2]int) int { return cmp.Or(x[0]-y[0], x[1]-y[1]) })
	names := []string{}
	for _, place := range left {
		one := cellJson{Cell: sheet.cellName(place[1], place[0]), Text: sheet.cell(sheet.columns[place[1]], sheet.rows[place[0]])}
		if len(made.LeftOut) < 100 {
			made.LeftOut = append(made.LeftOut, one)
		}
		if one.Text == "" {
			names = append(names, one.Cell+" (empty)")
		} else {
			names = append(names, one.Cell+" "+quoted(shorten(one.Text, self.settings)))
		}
	}
	if len(names) != 0 {
		notes = append(notes, fmt.Sprintf("left out %s without a number: %s", counted(len(names), "cell"), named(names, self.settings)))
	}
	for at := range sheet.columns {
		if facts.wordColumns[at] {
			notes = append(notes, fmt.Sprintf("%s holds no numbers", sheet.title(at)))
		}
	}
	for _, text := range facts.empties {
		notes = append(notes, text+" is empty")
	}
	notes = append(notes, self.totals(facts)...)
	notes = append(notes, made.Notes...)
	if facts.unlike != 0 {
		notes = append(notes, fmt.Sprintf("%s in the where is no number, and is neither more nor less than one", counted(facts.unlike, "cell")))
	}
	notes = append(append(slices.Clone(facts.wheres), facts.told...), notes...)
	made.Notes = append(slices.Clone(notes), facts.cut...)
	return notes
}

func counted(count int, name string) string {
	if count == 1 {
		return "1 " + name
	}
	return fmt.Sprintf("%d %ss", count, name)
}

// Rows that look like sums of the others, and were reckoned with like them.
func (self *run) totals(facts *facts) []string {
	if len(facts.columns) == 0 {
		return nil
	}
	found := []string{}
	for _, row := range self.sheet.rows {
		for _, cell := range row.cells {
			switch strings.ToLower(strings.TrimRight(cell, ":")) {
			case "total", "totals", "grand total", "subtotal", "sum":
				text := fmt.Sprintf("row %d", row.number)
				if 1 < len(self.sheet.tables) {
					text += " of " + row.table.shownName()
				}
				found = append(found, text+" is "+quoted(cell))
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	return []string{named(found, self.settings) + ", and counts here like any other"}
}

// The first and the last day of a table, by its first column of days.
func (self *run) days(one *table) (first string, last string) {
	if len(one.rows) == 0 {
		return "", ""
	}
	for place := range one.rows[0].cells {
		first, last = "", ""
		for _, row := range one.rows {
			if len(row.cells) <= place || row.cells[place] == "" {
				continue
			}
			day := plainDay(row.cells[place])
			if day == "" {
				first = ""
				break
			}
			day = day[:10]
			if first == "" || day < first {
				first = day
			}
			last = max(last, day)
		}
		if first != "" {
			return first, last
		}
	}
	return "", ""
}
