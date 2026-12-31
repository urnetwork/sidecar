//go:build !ios_extension && !sidecar_http

// What a written table lacks beside the tables that it was made from (DESIGN-COMPUTE §33.8): a header, or a row less, since
// the header of one that was read went in among the values. The second is said only where it is certain: the row has a
// column's name, and what stands in the same place of the others is from that very column. Rows that are called after columns
// and hold something else are a summary, of which nothing is said.

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// How much of a table that was read is kept for those that are made from it.
const harnessSourceTableByteCount = 32 * 1024

func harnessTableToRemember(name string, table *ToolTable, facts [3]string) *harnessRememberedTable {
	held := &harnessRememberedTable{name: name, header: table.Header, facts: facts, columns: table.Columns, isWhole: true}
	byteCount := 0
	for _, row := range table.Rows {
		for _, cell := range row {
			byteCount += len(cell) + 1
		}
		if harnessSourceTableByteCount < byteCount {
			held.isWhole = false
			break
		}
		held.rows = append(held.rows, row)
	}
	return held
}

// The tables that the script read and that the run didn't write, and then those of its earlier calls.
func (self *harnessShellNoter) sourceTables() []*harnessRememberedTable {
	sources, zone := []*harnessRememberedTable{}, harnessTimeZoneOf(self.look.network)
	for _, read := range self.seen.reads {
		name := self.shown(read.place)
		if held := self.memory.file(name); held != nil && held.isMade || slices.ContainsFunc(sources, func(source *harnessRememberedTable) bool { return source.name == name }) {
			continue
		}
		if table := ToolTableOf(read.place.path, read.content); table != nil {
			sources = append(sources, harnessTableToRemember(name, table, harnessFileFacts(read, table, zone)))
		}
	}
	for _, table := range self.memory.tablesRead() {
		if !slices.ContainsFunc(sources, func(source *harnessRememberedTable) bool { return source.name == table.name }) {
			sources = append(sources, table)
		}
	}
	return sources
}

// The tables that the run of a call read, none for a call of no agent.
func harnessTablesRead(ctx context.Context) []*harnessRememberedTable {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.agent == nil {
		return []*harnessRememberedTable{}
	}
	return call.agent.runMemory(call.run.runId).tablesRead()
}

// Whether a row that two tables have is in both, of the two tables that a file was made from, "" where it was made from
// others or they have no columns in common.
func (self *harnessShellNoter) sharedBefore(save *harnessShellSave) string {
	tables, names := []*ToolTable{}, []harnessShellPlace{}
	for _, read := range self.seen.reads[:save.readCount] {
		if read.place == save.place || slices.Contains(names, read.place) {
			continue
		}
		table := ToolTableOf(read.place.path, read.content)
		if table == nil || table.Header == "" {
			return ""
		}
		tables, names = append(tables, table), append(names, read.place)
	}
	if len(tables) != 2 || tables[0].Header != tables[1].Header {
		return ""
	}
	return harnessSharedRows(tables[0], tables[1])
}

// What a table that was written has that a table seldom means to have: no names over its columns, or a row of names among
// the others, its own or those of a table that it was made from.
func (self *harnessChange) tableLines(settings *HarnessNoteSettings) []string {
	flaw := self.tableFlaw()
	if flaw == nil {
		return []string{}
	}
	row := func(before string, at int) string {
		if self.isCounted {
			return ""
		}
		return before + strconv.Quote(harnessNoteLine(strings.Join(flaw.table.Rows[at], ","), 0, settings))
	}
	if flaw.isOwn {
		return []string{fmt.Sprintf("  line %d is the header once more, counted as a row%s", flaw.table.Lines[flaw.named], row(": ", flaw.named))}
	}
	lines := []string{}
	switch {
	case !flaw.isHeadless:
	case flaw.named == 0:
		lines = append(lines, "  it has no header of its own")
	case flaw.source == nil:
		lines = append(lines, "  it has no header: line 1 is a row already"+row(", ", 0))
	case flaw.source.isCounted:
		lines = append(lines, "  it has no header: line 1 is a row already"+row(", ", 0)+". "+harnessShownName(flaw.source.name)+" has one")
	default:
		lines = append(lines, "  it has no header: line 1 is a row already"+row(", ", 0)+". "+harnessShownName(flaw.source.name)+" has one: "+harnessNoteLine(flaw.source.header, 0, settings))
	}
	if 0 <= flaw.named {
		lines = append(lines, fmt.Sprintf("  line %d is the header of a file that was read, counted as a row%s", flaw.table.Lines[flaw.named], row(": ", flaw.named)))
	}
	return lines
}

// What is wrong with the names of a table's columns.
type harnessTableFlaw struct {
	table *ToolTable
	// The row that is names and no values, -1 for none, and whether they are the table's own names once more and not those of
	// a table that was read.
	named int
	isOwn bool
	// Its first line is a row. source is a table that was read and has a header, nil for none.
	isHeadless bool
	source     *harnessRememberedTable
}

// The flaw of a table that was written, nil for none.
func (self *harnessChange) tableFlaw() *harnessTableFlaw {
	if self.after == nil {
		return nil
	}
	table := ToolTableOf(self.path, []byte(*self.after))
	if table == nil || len(table.Rows) == 0 {
		return nil
	}
	counted, isSummary := -1, false
	for i := range table.Rows {
		if slices.Contains(table.Repeated, i) {
			return &harnessTableFlaw{table: table, named: i, isOwn: true}
		}
		if isNamed, isFrom := harnessIsNamedRow(table.Rows, i, self.sources); isFrom {
			counted = i
			break
		} else if isNamed {
			isSummary = true
		}
	}
	flaw := &harnessTableFlaw{table: table, named: counted}
	at := slices.IndexFunc(self.sources, func(source *harnessRememberedTable) bool { return source.header != "" })
	if 0 <= at {
		flaw.source = self.sources[at]
	}
	flaw.isHeadless = table.Headless && !(isSummary && counted < 0) && (0 <= at || len(self.sources) == 0)
	if !flaw.isHeadless && counted < 0 {
		return nil
	}
	return flaw
}

// Whether a row has the name of a column of a table that was read, and whether what stands in its place in the other rows is
// from that column.
func harnessIsNamedRow(rows [][]string, at int, sources []*harnessRememberedTable) (isNamed bool, isFrom bool) {
	for place, cell := range rows[at] {
		if cell == "" {
			continue
		}
		for _, source := range sources {
			for column, name := range source.columns {
				if !strings.EqualFold(name, cell) {
					continue
				}
				isNamed = true
				values := map[string]bool{}
				for _, row := range source.rows {
					if column < len(row) {
						values[row[column]] = true
					}
				}
				fromCount, otherCount := 0, 0
				for i, row := range rows {
					switch {
					case i == at || len(row) <= place || row[place] == "" || strings.EqualFold(row[place], cell):
					case values[row[place]]:
						fromCount += 1
					default:
						otherCount += 1
					}
				}
				if fromCount != 0 && (otherCount == 0 || !source.isWhole) {
					return true, true
				}
			}
		}
	}
	return isNamed, false
}
