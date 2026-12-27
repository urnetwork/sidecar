package filedoc

// filedoc_harm_test.go -- small files that were made to end the program that opens them, or to use up its memory.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func init() {
	// a parser's panic ends a test and a fuzz run, and isn't taken for a damaged file
	onPanic = func(fault any) { panic(fault) }
}

// Ends a panic as the package does for its callers, until the function that it gives is called.
func endPanics() func() {
	before := onPanic
	onPanic = func(fault any) {}
	return func() { onPanic = before }
}

// A PDF file whose table of objects is a stream with numbers of eight bytes. change is given each line of the table.
func testWidePdf(change func(number int, line *[3]int64)) []byte {
	out := bytes.NewBufferString("%PDF-1.7\n")
	packed := []string{`<</Type/Catalog/Pages 2 0 R>>`, `<</Type/Pages/Count 1/Kids[3 0 R]/MediaBox[0 0 200 400]>>`, `<</Type/Page/Parent 2 0 R>>`}
	head, body := "", ""
	for i, one := range packed {
		head += fmt.Sprintf("%d %d ", i+1, len(body))
		body += one + "\n"
	}
	lines := [][3]int64{{}, {2, 4, 0}, {2, 4, 1}, {2, 4, 2}, {1, int64(out.Len()), 0}}
	fmt.Fprintf(out, "4 0 obj\n<</Type/ObjStm/N 3/First %d/Length %d>>\nstream\n%s%s\nendstream\nendobj\n", len(head), len(head)+len(body), head, body)
	start := out.Len()
	lines = append(lines, [3]int64{1, int64(start), 0})
	table := []byte{}
	for number, line := range lines {
		change(number, &line)
		for _, one := range line {
			table = binary.BigEndian.AppendUint64(table, uint64(one))
		}
	}
	fmt.Fprintf(out, "5 0 obj\n<</Type/XRef/Size 6/Root 1 0 R/W[8 8 8]/Length %d>>\nstream\n%s\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", len(table), table, start)
	return out.Bytes()
}

func TestPdfPlacesBelowNothing(t *testing.T) {
	if _, err := Open("a.pdf", testWidePdf(func(number int, line *[3]int64) {}), DefaultLimits()); err != nil {
		t.Fatalf("numbers of eight bytes: %v", err)
	}
	for name, change := range map[string]func(number int, line *[3]int64){
		"a place in a stream": func(number int, line *[3]int64) {
			if number == 1 {
				line[2] = -1
			}
		},
		"a stream": func(number int, line *[3]int64) {
			if number == 1 {
				line[1] = -4
			}
		},
		"a place in the file": func(number int, line *[3]int64) {
			if number == 4 {
				line[1] = -1 << 62
			}
		},
		"a place past the stream": func(number int, line *[3]int64) {
			if number == 1 {
				line[2] = 1<<62 + 1
			}
		},
	} {
		if file, err := Open("a.pdf", testWidePdf(change), DefaultLimits()); err == nil || file != nil || ReadOnlyId(err) != ReadOnlyDamaged {
			t.Errorf("%s: %v %v", name, file, err)
		}
	}
}

// Whatever a parser stumbles over is a damaged file to the callers, and never their end.
func TestPanicIsDamagedFile(t *testing.T) {
	defer endPanics()()
	isDamaged := func(what string, err error) {
		t.Helper()
		if err == nil || ReadOnlyId(err) != ReadOnlyDamaged || !strings.Contains(err.Error(), "nil pointer") {
			t.Errorf("%s: %v", what, err)
		}
	}
	// without limits every parser stumbles
	tools := &Tools{}
	for name, content := range map[string][]byte{"a.xlsx": testWorkbook(t), "a.docx": testDocument(t, testBody), "a.pdf": testPdf(testPdfObjects, "")} {
		file, err := Open(name, content, nil)
		if isDamaged("Open "+name, err); file != nil {
			t.Errorf("%s was opened", name)
		}
		_, err = tools.Apply(name, content, []byte("[]"))
		isDamaged("Apply "+name, err)
		_, _, err = tools.Text(name, content)
		isDamaged("Text "+name, err)
		_, err = tools.WithText(name, content, "a")
		isDamaged("WithText "+name, err)
		if merged, ok := tools.Merge(name, content, []byte("[]"), content); ok || merged != nil {
			t.Errorf("%s was merged", name)
		}
		// a file that is open reads more of itself with each change
		if file, err = Open(name, content, DefaultLimits()); err != nil {
			t.Fatal(err)
		}
		isDamaged("Do "+name, file.Do(nil))
	}
	_, err := NewMarkdown("a", nil)
	isDamaged("NewMarkdown", err)
	_, err = NewTable("a.csv", "a,b\n", nil)
	isDamaged("NewTable", err)
}

// A workbook with one sheet of cells, in the order of their rows, and names.
func testFormulaBook(t testing.TB, names string, rows ...string) []byte {
	sheet := strings.Builder{}
	for i, one := range rows {
		fmt.Fprintf(&sheet, `<row r="%d">%s</row>`, i+1, one)
	}
	return zipOf(t, "_rels/.rels", testRelations+`<Relationship Id="a" Type="x/officeDocument" Target="xl/workbook.xml"/></Relationships>`, "[Content_Types].xml", `<Types/>`,
		"xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Budget" sheetId="1" r:id="b"/></sheets><definedNames>`+names+`</definedNames></workbook>`,
		"xl/_rels/workbook.xml.rels", testRelations+`<Relationship Id="b" Type="x/worksheet" Target="s.xml"/></Relationships>`,
		"xl/s.xml", `<worksheet><sheetData>`+sheet.String()+`</sheetData></worksheet>`)
}

func textBytes(book *Workbook) int {
	size := 0
	for _, one := range book.sheets {
		one.eachCell(func(row *sheetRow, cell *sheetCell) { size += len(cell.value.text) })
	}
	return size
}

// Cells that each double the one above have no more letters than a cell can, whatever joins them.
func TestWorkbookDoublingTexts(t *testing.T) {
	for _, formula := range []string{
		"A%[2]d&amp;A%[2]d", "CONCATENATE(A%[2]d,A%[2]d)", "CONCAT(A%[2]d:A%[2]d,A%[2]d)", `TEXTJOIN(A%[2]d,TRUE,A%[2]d,"b")`, "REPT(A%[2]d,2)", `SUBSTITUTE(A%[2]d,"a","aa")`, `SUBSTITUTE(A%[2]d,"a",A%[2]d,1)&amp;"a"`,
		"REPLACE(A%[2]d,1,0,A%[2]d)", `TEXT(A%[2]d,";;;@@")`, "UPPER(A%[2]d)&amp;LOWER(A%[2]d)", "IF(TRUE,A%[2]d,0)&amp;A%[2]d",
	} {
		rows := []string{`<c r="A1" t="str"><v>aaaaaaaaaaaaaaaa</v></c>`}
		for i := range 40 {
			rows = append(rows, fmt.Sprintf(`<c r="A%d"><f>`+formula+`</f></c>`, i+2, i+1))
		}
		book := openBook(t, testFormulaBook(t, "", rows...))
		if size := textBytes(book); size > 40*cellLetterCount || size < 20000 {
			t.Errorf("%s: %d bytes", formula, size)
		}
		if formula != "A%[2]d&amp;A%[2]d" {
			continue
		}
		for row, wanted := range map[int]string{10: strings.Repeat("a", 16<<10), 11: "#VALUE!", 40: "#VALUE!"} {
			if _, got := book.Input(1, row, 0); got != wanted {
				t.Errorf("row %d has %d letters: %.20s", row+1, len(got), got)
			}
		}
	}
	for text, fits := range map[string]bool{strings.Repeat("é", 32767): true, strings.Repeat("é", 32768): false, strings.Repeat("😀", 16383): true, strings.Repeat("😀", 16384): false} {
		if fitsCell(text) != fits {
			t.Errorf("%d bytes of %.4s", len(text), text)
		}
	}
}

// What all cells and all values of a table hold together costs work, and so does looking through long texts.
func TestWorkbookTextsTogether(t *testing.T) {
	long := strings.Repeat("a", 30000)
	limits := DefaultLimits()
	limits.WorkCount = 100000
	most := limits.WorkCount*madeByteCount + 2*len(long)
	for _, formula := range []string{`A$1&amp;ROW()`, `SUMPRODUCT(--(A$1:A$2000&amp;A$1="b"))`, `UPPER(A$1)`, `COUNTIF(A$1:A$2000,"*` + strings.Repeat("a", 200) + `b*")`, `SEARCH("a*b",A$1)`, `SUMPRODUCT(--(A$1:A$2000=A$1))`,
		`MATCH("*` + strings.Repeat("a", 200) + `b",A$1:A$2000,0)`, `COMBIN(9999,4999)+COMBIN(9999,4999)`} {
		rows := []string{`<c r="A1" t="str"><v>` + long + `</v></c><c r="B1"><f>` + formula + `</f></c>`}
		for i := range 2000 {
			rows = append(rows, fmt.Sprintf(`<c r="A%d"><f>A$1</f><v>1</v></c><c r="B%d"><f>%s</f></c>`, i+2, i+2, formula))
		}
		for i := range 5 {
			rows[i+1] = strings.Replace(rows[i+1], "<v>1</v>", "", 1)
		}
		start := time.Now()
		file, err := Open("a.xlsx", testFormulaBook(t, "", rows...), limits)
		if err != nil {
			t.Fatal(err)
		}
		book := file.(*Workbook)
		if size := textBytes(book) - 7*len(long); size > most {
			t.Errorf("%.40s: %d bytes", formula, size)
		}
		took := time.Since(start)
		t.Logf("%.40s: %v", formula, took)
		if !book.isLost || took > 20*time.Second {
			t.Errorf("%.40s: %v, all of it was worked out: %v", formula, took, !book.isLost)
		}
	}
}

// One cell far down makes a table long. The work ends while a table is filled, and not only before and after it.
func TestWorkbookTablesOfNothing(t *testing.T) {
	limits := DefaultLimits()
	limits.WorkCount = 35000
	for _, one := range []struct{ far, formula string }{
		{"A10000", `SUMPRODUCT((A1:A10000&amp;"y")&amp;REPT("x",32000))`},
		{"A10000", `SUMPRODUCT(--(REPT("x",32000)&amp;(A1:A10000&amp;"y")="z"))`},
		{"XFD20000", `SUBTOTAL(9,A2:XFD20000)`},
	} {
		row := strings.TrimLeft(one.far, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
		content := testFormulaBook(t, "", `<c r="B1"><f>`+one.formula+`</f></c></row><row r="`+row+`"><c r="`+one.far+`"><v>1</v></c>`)
		before, after := runtime.MemStats{}, runtime.MemStats{}
		runtime.ReadMemStats(&before)
		start := time.Now()
		file, err := Open("a.xlsx", content, limits)
		if err != nil {
			t.Fatal(err)
		}
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		if made := (after.TotalAlloc - before.TotalAlloc) >> 20; made > 30 || took > 5*time.Second || !file.(*Workbook).isLost {
			t.Errorf("%s: %d MB in %v, all of it was worked out: %v", one.formula, made, took, !file.(*Workbook).isLost)
		}
	}
}

// Names that have other names many times, and one long formula that many cells share.
func TestWorkbookFormulasThatGrow(t *testing.T) {
	names := ""
	for i := range 8 {
		names += fmt.Sprintf(`<definedName name="name_%d">%s1</definedName>`, i, strings.Repeat(fmt.Sprintf("name_%d+", i+1), 900))
	}
	names += `<definedName name="name_8">Budget!$A$1</definedName><definedName name="Two">Three+Three</definedName><definedName name="Three">Budget!$A$1*3</definedName>`
	book := openBook(t, testFormulaBook(t, names, `<c r="A1"><v>7</v></c><c r="B1"><f>name_0</f></c><c r="C1"><f>Two</f></c>`))
	if book.pieceCount > 100000 {
		t.Errorf("%d pieces", book.pieceCount)
	}
	if _, got := book.Input(1, 0, 1); got != "" {
		t.Errorf("names without an end gave %s", got)
	}
	if _, got := book.Input(1, 0, 2); got != "42" {
		t.Errorf("a name in a name gave %s", got)
	}

	limits := DefaultLimits()
	limits.TotalByteCount, limits.FormulaCount = 1<<20, 500
	shared := []string{`<c r="A1"><f t="shared" ref="A1:A400" si="0">` + strings.Repeat("B1+", 2600) + `B1</f></c>`}
	for i := range 399 {
		shared = append(shared, fmt.Sprintf(`<c r="A%d"><f t="shared" si="0"/></c>`, i+2))
	}
	if _, err := Open("a.xlsx", testFormulaBook(t, "", shared...), limits); ReadOnlyId(err) != ReadOnlyTooLarge {
		t.Errorf("a shared formula: %v", err)
	}
	// with room for the text, the trees still end somewhere, and what isn't read shows as old
	limits.TotalByteCount = 1 << 24
	file, err := Open("a.xlsx", testFormulaBook(t, "", shared...), limits)
	if err != nil {
		t.Fatal(err)
	}
	book = file.(*Workbook)
	if book.pieceCount > formulaPieceCount*limits.FormulaCount+2*formulaByteCount || !book.isLost {
		t.Errorf("%d pieces, all of it was read: %v", book.pieceCount, !book.isLost)
	}
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 0, Column: 1, Text: "5"})
	if book.Undo(); !book.isLost {
		t.Errorf("after undo the formulas that weren't read look current")
	}

	// the same trees again and again, as rows come and go, are no more than they were
	limits = DefaultLimits()
	limits.FormulaCount = 100
	rows := []string{`<c r="A1"><v>1</v></c>`}
	for i := range 90 {
		rows = append(rows, fmt.Sprintf(`<c r="A%d"><f>A%d+1</f></c>`, i+2, i+1))
	}
	if file, err = Open("a.xlsx", testFormulaBook(t, "", rows...), limits); err != nil {
		t.Fatal(err)
	}
	book = file.(*Workbook)
	for range 20 {
		must(t, book, &Step{Op: OpRows, Sheet: 1, Row: 50, Rows: 1, On: true})
	}
	if _, got := book.Input(1, 110, 0); got != "91" || book.isLost {
		t.Errorf("after 20 more rows the last gives %s, and formulas weren't read: %v", got, book.isCut)
	}
}

// One text of the file in many places: cells, the columns' letters of many sheets, the form of a number.
func TestWorkbookTextInManyPlaces(t *testing.T) {
	limits := DefaultLimits()
	limits.TotalByteCount = 1 << 20
	content := zipOf(t, "_rels/.rels", testRelations+`<Relationship Id="a" Type="x/officeDocument" Target="xl/workbook.xml"/></Relationships>`, "[Content_Types].xml", `<Types/>`,
		"xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Budget" sheetId="1" r:id="b"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels", testRelations+`<Relationship Id="b" Type="x/worksheet" Target="s.xml"/><Relationship Id="c" Type="x/sharedStrings" Target="t.xml"/></Relationships>`,
		"xl/s.xml", `<worksheet><sheetData><row>`+strings.Repeat(`<c t="s"><v>0</v></c>`, 1000)+`</row></sheetData></worksheet>`, "xl/t.xml", `<sst><si><t>`+strings.Repeat("a", 2000)+`</t></si></sst>`)
	if _, err := Open("a.xlsx", content, limits); ReadOnlyId(err) != ReadOnlyTooLarge {
		t.Errorf("a shared text: %v", err)
	}
	sheets := strings.Builder{}
	for i := range 200 {
		fmt.Fprintf(&sheets, `<sheet name="Sheet%d" sheetId="%d" r:id="b"/>`, i, i+1)
	}
	content = zipOf(t, "_rels/.rels", testRelations+`<Relationship Id="a" Type="x/officeDocument" Target="xl/workbook.xml"/></Relationships>`, "[Content_Types].xml", `<Types/>`,
		"xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`+sheets.String()+`</sheets></workbook>`,
		"xl/_rels/workbook.xml.rels", testRelations+`<Relationship Id="b" Type="x/worksheet" Target="s.xml"/></Relationships>`,
		"xl/s.xml", `<worksheet><sheetData><row r="1"><c r="XFD1"><v>1</v></c></row></sheetData></worksheet>`)
	if _, _, err := NewTools(nil).Text("a.xlsx", content); ReadOnlyId(err) != ReadOnlyTooLarge {
		t.Errorf("many sheets as text: %v", err)
	}
	long := strings.Repeat("a", 30000)
	for _, format := range []string{";;;" + strings.Repeat("@", 200), ";;;" + strings.Repeat("@", 5000), strings.Repeat("\"b\"", 5000)} {
		if got := formattedText(textValue(long), format, false); len(got) > cellByteCount {
			t.Errorf("%d bytes for %.10s", len(got), format)
		}
	}
	if got := formattedText(textValue("a"), `;;;"<"@">"@`, false); got != "<a>a" {
		t.Errorf("%s", got)
	}
}

// Many fields of a form that have one text, one list and one another's name.
func TestPdfFieldsThatGrow(t *testing.T) {
	limits := DefaultLimits()
	limits.TotalByteCount = 1 << 20
	for name, one := range map[string][2]string{
		"a value":  {`<</FT/Tx/T(a%d)/V 6 0 R/Rect[1 1 9 9]>>`, "(" + strings.Repeat("a", 20000) + ")"},
		"a name":   {`<</FT/Tx/T 6 0 R/TU(a%d)/Rect[1 1 9 9]>>`, "(" + strings.Repeat("a", 20000) + ")"},
		"choices":  {`<</FT/Ch/T(a%d)/Opt 6 0 R/Rect[1 1 9 9]>>`, "[" + strings.Repeat("(a)", 2000) + "]"},
		"a parent": {`<</FT/Tx/T(a%d)/Rect[1 1 9 9]>>`, "null"},
	} {
		parent := "(b)"
		if name == "a parent" {
			parent = "(" + strings.Repeat("b", 20000) + ")"
		}
		fields, objects := "", []string{}
		for i := range 200 {
			fields += fmt.Sprintf("%d 0 R ", i+7)
			objects = append(objects, fmt.Sprintf(strings.ReplaceAll(one[0], "%d", "%[1]d"), i))
		}
		objects = append([]string{`<</Type/Catalog/Pages 2 0 R/AcroForm 4 0 R>>`, `<</Type/Pages/Count 1/Kids[3 0 R]/MediaBox[0 0 200 400]>>`, `<</Type/Page/Parent 2 0 R/Annots[` + fields + `]>>`,
			`<</Fields[5 0 R]>>`, `<</T` + parent + `/Kids[` + fields + `]>>`, one[1]}, objects...)
		if _, err := Open("a.pdf", testPdf(objects, ""), limits); ReadOnlyId(err) != ReadOnlyTooLarge {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := Open("a.pdf", testPdf(objects, ""), DefaultLimits()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
