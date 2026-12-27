package filedoc

import (
	mathrand "math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTableChanges(t *testing.T) {
	for _, one := range []struct {
		name, text, wanted string
		step               *Step
	}{
		{"a cell", "a,\"b c\", d\r\n1,\"2,5\",3\r\n", "a,\"b c\", d\r\n1,\"3,5\",3\r\n", &Step{Op: OpCell, Row: 1, Column: 1, Text: "3,5"}},
		{"a cell that needs quotes", "a;b\n1;2\n", "a;b\n1;\"x;\"\"y\"\"\"\n", &Step{Op: OpCell, Row: 1, Column: 1, Text: `x;"y"`}},
		{"past the row's end", "a,b,c,d\n1\n", "a,b,c,d\n1,,,4\n", &Step{Op: OpCell, Row: 1, Column: 3, Text: "4"}},
		{"past the last row", "a,b\n1,2", "a,b\n1,2\n,\nx,\n", &Step{Op: OpCell, Row: 3, Column: 0, Text: "x"}},
		{"in nothing", "", "x\n", &Step{Op: OpCell, Text: "x"}},
		{"many", "a\tb\n1\t2\n", "a\tb\n1\t7\n\t9\n", &Step{Op: OpCells, Row: 1, Column: 1, Text: "7\n9"}},
		{"cleared", "a,b,c\n1,2,3\n", "a,,\n1,,\n", &Step{Op: OpClear, Column: 1, Rows: 5, Columns: 5}},
		{"a row in", "a,b\n1,2\n", "a,b\n,\n1,2\n", &Step{Op: OpRows, Row: 1, Rows: 1, On: true}},
		{"rows out", "a,b\n1,2\n3,4\n", "a,b\n", &Step{Op: OpRows, Row: 1, Rows: 2}},
		{"a column in", "a,b\n1,2\n", "a,,b\n1,,2\n", &Step{Op: OpColumns, Column: 1, Columns: 1, On: true}},
		{"a column at the end", "a,b\n1,2\n", "a,b,\n1,2,\n", &Step{Op: OpColumns, Column: 2, Columns: 1, On: true}},
		{"the last column out", "a,b\n1,2\n3\n", "a\n1\n3\n", &Step{Op: OpColumns, Column: 1, Columns: 1}},
		{"the first column out", "a,b\n1,2\n", "b\n2\n", &Step{Op: OpColumns, Columns: 1}},
	} {
		name := "x.csv"
		if strings.Contains(one.text, "\t") {
			name = "x.tsv"
		}
		table, err := NewTable(name, one.text, DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		edit, err := table.Do(one.step)
		if err != nil {
			t.Errorf("%s: %v", one.name, err)
			continue
		}
		got := one.text
		if edit != nil {
			got = got[:edit.Start] + edit.Text + got[edit.End:]
		}
		if got != one.wanted || table.text != got {
			t.Errorf("%s: %q, should be %q", one.name, got, one.wanted)
		}
	}
}

func TestTableSeparators(t *testing.T) {
	for text, wanted := range map[string]byte{"a,b\n1,2\n": ',', "a;b;c\n1,5;2;3\n": ';', "a\tb\n1\t2\n": '\t', "a|b\n1|2\n": '|', "one word": ',', "\"a;b\",c\n\"d;e\",f\n": ','} {
		if got := tableSeparator(text); got != wanted {
			t.Errorf("%q: %q, should be %q", text, got, wanted)
		}
	}
}

func TestCellNames(t *testing.T) {
	for _, place := range [][2]int{{0, 0}, {2, 25}, {9, 26}, {1048575, 16383}, {4, 701}, {4, 702}} {
		row, column, ok := cellPlace(CellName(place[0], place[1]))
		if !ok || row != place[0] || column != place[1] {
			t.Errorf("%v: %s gives %d %d", place, CellName(place[0], place[1]), row, column)
		}
	}
	for _, name := range []string{"", "A", "1", "A0", "XFE1", "A1048577", "A1B", "$", "A$"} {
		if _, _, ok := cellPlace(name); ok {
			t.Errorf("%q is a cell", name)
		}
	}
}

// What is put in a cell stands in it after, and no other cell is changed by it.
func checkTable(t testing.TB, text string, steps []*Step) {
	table, err := NewTable("x.csv", text, DefaultLimits())
	if err != nil {
		return
	}
	for _, step := range steps {
		rows, columns := table.Size()
		before := [][]string{}
		for i := range rows {
			line := []string{}
			for j := range columns {
				line = append(line, table.Input(i, j))
			}
			before = append(before, line)
		}
		held := table.text
		edit, err := table.Do(step)
		if err != nil {
			if table.text != held {
				t.Fatalf("a refused %+v changed %q", step, held)
			}
			continue
		}
		if edit != nil && held[:edit.Start]+edit.Text+held[edit.End:] != table.text {
			t.Fatalf("%+v of %q: %+v isn't %q", step, held, edit, table.text)
		}
		if step.Op == OpCell {
			if got := table.Input(step.Row, step.Column); got != step.Text {
				t.Fatalf("%+v of %q: %q", step, held, got)
			}
			for i := range rows {
				for j := range columns {
					if got := table.Input(i, j); (i != step.Row || j != step.Column) && got != before[i][j] {
						t.Fatalf("%+v of %q changed %d %d to %q", step, held, i, j, got)
					}
				}
			}
		}
	}
}

func TestTableRandomChanges(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(3, 1593))
	pieces := []string{"a", ",", "\"", "\n", "\r\n", "1.5", " ", "é", "x y"}
	for range 400 {
		text := strings.Builder{}
		for range random.IntN(40) {
			text.WriteString(pieces[random.IntN(len(pieces))])
		}
		steps := []*Step{}
		for range 6 {
			value := strings.Builder{}
			for range random.IntN(4) {
				value.WriteString(pieces[random.IntN(len(pieces))])
			}
			steps = append(steps, &Step{Op: []string{OpCell, OpCell, OpCells, OpClear, OpRows, OpColumns}[random.IntN(6)], Row: random.IntN(6), Column: random.IntN(5), Rows: 1 + random.IntN(2), Columns: 1 + random.IntN(2), On: random.IntN(2) == 0, Text: strings.ReplaceAll(value.String(), "\r", "")})
		}
		checkTable(t, text.String(), steps)
	}
}

func FuzzTable(f *testing.F) {
	f.Add("a,b\n\"c\n\",d\r\n", "x,\"y", uint8(1), uint8(1))
	f.Fuzz(func(t *testing.T, text string, typed string, row uint8, column uint8) {
		if !utf8.ValidString(text) || !textFits(typed) || strings.Contains(typed, "\r") || len(text) > 2000 {
			return
		}
		defer endless(text, typed)()
		checkTable(t, text, []*Step{{Op: OpCell, Row: int(row % 20), Column: int(column % 20), Text: typed}, {Op: OpCells, Row: int(row % 20), Text: typed}, {Op: OpColumns, Column: int(column % 20), Columns: 1}})
	})
}
