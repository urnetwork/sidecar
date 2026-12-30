//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"testing"
)

// A first row is a header by what stands below it, and one that can't be told from the others is none.
func TestToolTableTellsItsHeader(t *testing.T) {
	for _, one := range []struct {
		name, content, header string
		headless              bool
		rows                  int
	}{
		{name: "a.csv", content: "day,who,sum\n2025-05-04,Oren,12.50\n2025-05-19,Tamsin,8\n", header: "day,who,sum", rows: 2},
		{name: "a.CSV", content: "\xef\xbb\xbfwho;sum\r\nOren;12,50\r\n", header: "who;sum", rows: 1},
		{name: "a.tsv", content: "who\tplace\nOren\tQuay 4\n", header: "who\tplace", rows: 1},
		{name: "a.csv", content: "who,note\n\"Oren, the elder\",\"two\nlines, 2\"\n", header: "who,note", rows: 1},
		{name: "a.csv", content: "Oren,12.50\nTamsin,8\n", headless: true, rows: 2},
		{name: "a.csv", content: "2025-05-04,Oren\n2025-05-19,Tamsin\n", headless: true, rows: 2},
		// years over amounts are names, and over years they aren't
		{name: "a.csv", content: "who,2024,2025\nOren,12.50,8\nTamsin,3,4\n", header: "who,2024,2025", rows: 2},
		{name: "a.csv", content: "Oren,2024\nTamsin,2025\n", headless: true, rows: 2},
		{name: "a.csv", content: "Oren,2024\nTamsin,12\n", rows: 2},
		{name: "a.csv", content: "2024,2025\n12.50,8\n", headless: true, rows: 2},
		// a column without a name, as of a row's number
		{name: "a.csv", content: ",who,sum\n0,Oren,12.50\n1,,8\n", header: ",who,sum", rows: 2},
		{name: "a.csv", content: "q1,q2\n12.50,8\n", header: "q1,q2", rows: 1},
		{name: "a.csv", content: "flat 4,Oren\nflat 5,Tamsin\n", rows: 2},
		// what stands for no value tells nothing
		{name: "a.csv", content: "who,sum\nOren,-\nTamsin,8\nPia,n/a\n", header: "who,sum", rows: 3},
		// words over words: which of them are names isn't known
		{name: "a.csv", content: "who,colour\nOren,green\n", rows: 2},
		{name: "a.csv", content: "who,who\nOren,3\n", rows: 2},
		{name: "a.csv", content: "who,sum\n", rows: 1},
	} {
		table := ToolTableOf(one.name, []byte(one.content))
		if table == nil || table.Header != one.header || table.Headless != one.headless || len(table.Rows) != one.rows {
			t.Errorf("%q: %+v", one.content, table)
		}
	}
	for name, content := range map[string]string{"a.txt": "who,sum\nOren,3\n", "a.csv": "one word\nand another 2\n", "b.csv": "", "c.csv": "a,\xff\n1,2\n"} {
		if table := ToolTableOf(name, []byte(content)); table != nil {
			t.Errorf("%s is taken for a table: %+v", name, table)
		}
	}
}

func TestToolTableKnowsItsDaysAndASecondHeader(t *testing.T) {
	table := ToolTableOf("a.csv", []byte("day,who,sum\n2025-05-19,Oren,1\nday,who,sum\n2025-05-04T09:00:00Z,Tamsin,2\n"))
	if table.FirstDay != "2025-05-04" || table.LastDay != "2025-05-19" || !slices.Equal(table.Repeated, []int{1}) || table.Lines[1] != 3 {
		t.Errorf("%+v", table)
	}
	// an empty cell under a column without a name is no header
	if table := ToolTableOf("a.csv", []byte("who,,sum\nOren,,3\n")); table.Header == "" || len(table.Repeated) != 0 {
		t.Errorf("%+v", table)
	}
	// 04/05 is a day of April or of May
	if table := ToolTableOf("a.csv", []byte("day,sum\n04/05/2025,1\n")); table.FirstDay != "" || table.Header == "" {
		t.Errorf("%+v", table)
	}
}

func TestToolTableHeaderOfALine(t *testing.T) {
	markdown := []byte("# Lamps\n\n| who | sum |\n|---|---:|\n| Oren | 3 |\n| Tamsin | 4 |\n\ntext\n")
	for line, want := range map[int]string{3: "", 5: "| who | sum |", 6: "| who | sum |", 8: ""} {
		if header := ToolTableHeaderOf("a.md", markdown, line); header != want {
			t.Errorf("line %d: %q", line, header)
		}
	}
	csv := []byte("who,sum\nOren,3\n")
	if ToolTableHeaderOf("a.csv", csv, 2) != "who,sum" || ToolTableHeaderOf("a.csv", csv, 1) != "" || ToolTableHeaderOf("a.csv", []byte("Oren,3\nTamsin,4\n"), 2) != "" {
		t.Error("a line of a .csv has another header")
	}
}
