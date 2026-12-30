package calc

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/urnetwork/sidecar/ownline"
)

// The tables of a call as one: their rows one after the other, their columns put together by name. Not safe for concurrent
// use, since a column's cells are read once they are asked for.
type sheet struct {
	settings *Settings
	tables   []*table
	columns  []*column
	rows     []sheetRow
	// "." or ",", where the caller says what parts a number's decimals.
	mark string
}

type sheetRow struct {
	table *table
	tableRow
}

type column struct {
	// Its header, "" for none.
	name string
	// Which cell of a row it is, by the table's place among the tables, -1 for a table that hasn't got it.
	places []int
	// Its cells by the sheet's rows, nil until they are asked for.
	values []value
	// How many of them are numbers, and how many are anything else that isn't empty.
	numberCount int
	textCount   int
	// One of them is a day, so that an empty cell is a missing day and not 0.
	hasDays bool
	// Money's sign by row, nil where there is one kind of money or none.
	moneySigns []string
}

func newSheet(tables []*table, mark string, settings *Settings) (*sheet, error) {
	self := &sheet{settings: settings, tables: tables, mark: mark}
	return self, self.join()
}

// Puts the tables' columns and rows together.
func (self *sheet) join() error {
	self.columns, self.rows = nil, nil
	for at, one := range self.tables {
		if (one.header == nil) != (self.tables[0].header == nil) {
			with, without := one, self.tables[0]
			if one.header == nil {
				with, without = without, with
			}
			return refuse("%s has a header and %s has none. Reckon with each by itself, or say which with --header or --no-header", with.shownName(), without.shownName())
		}
		cells := one.header
		if cells == nil && 0 < len(one.rows) {
			widest := slices.MaxFunc(one.rows, func(x tableRow, y tableRow) int { return len(x.cells) - len(y.cells) })
			cells = make([]string, len(widest.cells))
		}
		for place, name := range cells {
			var known *column
			for i, column := range self.columns {
				// in one table each cell of the header is a column of its own
				if column.places[at] < 0 && (one.header == nil && i == place || one.header != nil && alike(column.name, name)) {
					known = column
					break
				}
			}
			if known == nil {
				known = &column{name: name, places: slices.Repeat([]int{-1}, len(self.tables))}
				self.columns = append(self.columns, known)
			}
			known.places[at] = place
		}
		for _, row := range one.rows {
			self.rows = append(self.rows, sheetRow{table: one, tableRow: row})
		}
	}
	return nil
}

// Whether two names of a column are the same: letter case and the spaces around don't count.
func alike(x string, y string) bool {
	return strings.EqualFold(strings.Join(strings.Fields(x), " "), strings.Join(strings.Fields(y), " "))
}

// Letters and digits alone, for a name that is nearly a header's: unit_price for "Unit price".
func bareName(name string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			return unicode.ToLower(c)
		}
		return -1
	}, name)
}

func (self *sheet) headers() []string {
	names := []string{}
	for _, column := range self.columns {
		if column.name != "" {
			names = append(names, column.name)
		}
	}
	return names
}

// The column that a header names, -1 for none.
func (self *sheet) named(name string) (int, error) {
	for _, same := range []func(header string) bool{
		func(header string) bool { return alike(header, name) },
		func(header string) bool { return bareName(name) != "" && bareName(header) == bareName(name) },
	} {
		found := []int{}
		for i, column := range self.columns {
			if column.name != "" && same(column.name) {
				found = append(found, i)
			}
		}
		if len(found) == 1 {
			return found[0], nil
		}
		if 1 < len(found) {
			letters := []string{}
			for _, at := range found {
				letters = append(letters, fmt.Sprintf("%s (%s)", letterOf(at), ownline.Name(self.columns[at].name)))
			}
			return -1, refuse("%d columns are called %s: %s. Write the letter of the one you mean", len(found), name, strings.Join(letters, ", "))
		}
	}
	return -1, nil
}

// A, B, ..., Z, AA and on, as a spreadsheet counts its columns.
func letterOf(at int) string {
	letters := ""
	for at += 1; 0 < at; at = (at - 1) / 26 {
		letters = string(rune('A'+(at-1)%26)) + letters
	}
	return letters
}

// The place of a column by its letter, -1 for what isn't one.
func placeOf(letters string) int {
	if letters == "" || 3 < len(letters) {
		return -1
	}
	at := 0
	for _, c := range strings.ToUpper(letters) {
		if c < 'A' || 'Z' < c {
			return -1
		}
		at = at*26 + int(c-'A') + 1
	}
	return at - 1
}

// The column with a letter, which has to be the same one in each table.
func (self *sheet) lettered(letters string) (int, error) {
	place := placeOf(letters)
	if place < 0 {
		return -1, nil
	}
	found := -1
	for i, column := range self.columns {
		if column.places[0] == place {
			found = i
		}
	}
	for at, one := range self.tables {
		other := slices.IndexFunc(self.columns, func(column *column) bool { return column.places[at] == place })
		if other != found {
			title := func(i int) string {
				if i < 0 {
					return "nothing"
				}
				return self.title(i)
			}
			return -1, refuse("column %s is %s in %s and %s in %s. Write a column's name, which is the same in each", strings.ToUpper(letters), title(found), self.tables[0].shownName(),
				title(other), one.shownName())
		}
	}
	return found, nil
}

// How a column is told to the caller: its letter, its header and one of its cells.
func (self *sheet) describe(at int) string {
	column := self.columns[at]
	text := letterOf(at)
	if column.name != "" {
		text += " " + ownline.Name(column.name)
	}
	for _, row := range self.rows {
		if cell := self.cell(column, row); cell != "" {
			return fmt.Sprintf("%s (%s)", text, shorten(cell, self.settings))
		}
	}
	return text
}

// The columns there are, for a caller that named another.
func (self *sheet) list() string {
	const most = 30
	texts := []string{}
	for i := range self.columns[:min(len(self.columns), most)] {
		texts = append(texts, self.describe(i))
	}
	if most < len(self.columns) {
		texts = append(texts, fmt.Sprintf("and %d more", len(self.columns)-most))
	}
	return strings.Join(texts, ", ")
}

func (self *sheet) cell(column *column, row sheetRow) string {
	for at, one := range self.tables {
		if one == row.table {
			if place := column.places[at]; 0 <= place && place < len(row.cells) {
				return row.cells[place]
			}
			break
		}
	}
	return ""
}

// A cell's name as a spreadsheet has it, with its file where there are several.
func (self *sheet) cellName(at int, row int) string {
	one := self.rows[row]
	letter := letterOf(at)
	if 1 < len(self.tables) {
		for i, table := range self.tables {
			if table == one.table {
				letter = letterOf(self.columns[at].places[i])
			}
		}
		return fmt.Sprintf("%s%d of %s", letter, one.number, one.table.shownName())
	}
	return fmt.Sprintf("%s%d", letter, one.number)
}

// Reads a column's cells. How a comma or a point is meant is told by the whole column of a table: one cell that can only
// mean one thing settles those that could mean two.
func (self *sheet) load(at int) *column {
	column := self.columns[at]
	if column.values != nil {
		return column
	}
	column.values = make([]value, len(self.rows))
	type style struct{ points, commas bool }
	tableStyles := map[*table]*style{}
	readings := make([]cellReading, len(self.rows))
	money := make([]string, len(self.rows))
	kinds := []string{}
	for i, row := range self.rows {
		text := self.cell(column, row)
		if text == "" {
			continue
		}
		reading, ok := readCell(text)
		if !ok {
			column.values[i] = textValue(text)
			column.textCount += 1
			column.hasDays = column.hasDays || plainDay(text) != ""
			continue
		}
		column.numberCount += 1
		readings[i] = reading
		column.values[i].kind = valueNumber
		if money[i] = reading.money; reading.money != "" && !slices.Contains(kinds, reading.money) {
			kinds = append(kinds, reading.money)
		}
		one := tableStyles[row.table]
		if one == nil {
			one = &style{}
			tableStyles[row.table] = one
		}
		one.points = one.points || !reading.comma.ok
		one.commas = one.commas || !reading.point.ok
	}
	if 1 < len(kinds) {
		column.moneySigns = money
	}
	for i, row := range self.rows {
		if column.values[i].kind != valueNumber {
			continue
		}
		reading, one := readings[i], tableStyles[row.table]
		isPoint := self.mark == "." || self.mark == "" && one.points && !one.commas
		isComma := self.mark == "," || self.mark == "" && one.commas && !one.points
		text := self.cell(column, row)
		taken := reading.point
		switch {
		case reading.point.same(reading.comma) || !reading.comma.ok:
		case !reading.point.ok || isComma:
			taken = reading.comma
		case isPoint || !strings.Contains(text, ",") || slices.Contains(pointMoney, reading.money):
			// $100,000 has thousands, where nothing in its column says otherwise. 1.234 is a number with three places where nothing says otherwise, as everywhere here
		default:
			column.values[i] = fail(failureUnclear, "%s %q can be %s or %s. Say which mark its decimals have: --decimal . or --decimal ,", self.cellName(at, i), text,
				plainNumber(reading.point), plainNumber(reading.comma))
			continue
		}
		column.values[i] = numberValue(taken.number, taken.places)
	}
	return column
}
