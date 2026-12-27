package filedoc

import (
	"archive/zip"
	"bytes"
	"io"
	mathrand "math/rand/v2"
	"strings"
	"testing"
	"time"
)

// A zip file of name and text, one after the other.
func zipOf(t testing.TB, parts ...string) []byte {
	out := bytes.Buffer{}
	writer := zip.NewWriter(&out)
	for i := 0; i < len(parts); i += 2 {
		part, err := writer.CreateHeader(&zip.FileHeader{Name: parts[i], Method: zip.Deflate, Modified: time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(part, parts[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func packedPart(t testing.TB, content []byte, name string) string {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range reader.File {
		if file.Name == name {
			part, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(part)
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}
	}
	return ""
}

const (
	testRelations = `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`
	testRelation  = `http://schemas.openxmlformats.org/officeDocument/2006/relationships/`
	testMain      = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"`
)

const testBudget = xmlHead + `<worksheet ` + testMain + `><dimension ref="A1:D6"/><sheetViews><sheetView workbookViewId="0" topLeftCell="A2"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="B4" sqref="B4"/></sheetView></sheetViews>` +
	`<cols><col min="1" max="1" width="20.5" customWidth="1"/><col min="2" max="3" width="12" customWidth="1" style="1"/></cols>` +
	`<sheetData><row r="1" spans="1:4"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>` +
	"\n  " + `<row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2" s="1"><v>1200</v></c><c r="C2"><f>B2*2</f><v>2400</v></c><c r="D2"><f>WEBSERVICE("https://example.com/")</f><v>7</v></c></row>` +
	`<row r="3"><c r="A3" t="inlineStr"><is><r><t>Fo</t></r><r><t>od</t></r></is></c><c r="B3" s="1"><v>40.5</v></c><c r="C3"><f t="shared" ref="C3:C4" si="0">B3*2</f><v>81</v></c></row>` +
	`<row r="4"><c r="B4" s="1"><v>9.5</v></c><c r="C4"><f t="shared" si="0"/><v>19</v></c></row>` +
	`<row r="6" ht="30" customHeight="1"><c r="A6" t="s"><v>4</v></c><c r="B6" s="1"><f>SUM(B2:B4)</f><v>1250</v></c><c r="C6"><f>IF(B6&gt;1000,"much","little")</f><v>much</v></c></row></sheetData>` +
	`<autoFilter ref="A1:C4"/><mergeCells count="2"><mergeCell ref="A8:C8"/><mergeCell ref="A6:A7"/></mergeCells>` +
	`<conditionalFormatting sqref="B2:B4"><cfRule type="expression" priority="1"><formula>B2&gt;$B$6</formula></cfRule></conditionalFormatting>` +
	`<dataValidations count="1"><dataValidation type="list" sqref="A3 A5"><formula1>$A$2:$A$4</formula1></dataValidation></dataValidations>` +
	`<hyperlinks><hyperlink ref="A6" location="Budget!B6"/></hyperlinks><rowBreaks count="1" manualBreakCount="1"><brk id="4" max="16383" man="1"/></rowBreaks><drawing r:id="rId1"/><legacyDrawing r:id="rId2"/></worksheet>`

func testWorkbook(t testing.TB) []byte {
	return zipOf(t,
		"[Content_Types].xml", xmlHead+`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="vml" ContentType="application/vnd.openxmlformats-officedocument.vmlDrawing"/>`+
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`+
			`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/><Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>`+
			`<Override PartName="/xl/drawings/drawing1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawing+xml"/><Override PartName="/xl/charts/chart1.xml" ContentType="application/vnd.openxmlformats-officedocument.drawingml.chart+xml"/><Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/><Override PartName="/xl/tables/table1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.table+xml"/></Types>`,
		"_rels/.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml", xmlHead+`<workbook `+testMain+`><bookViews><workbookView activeTab="1"/></bookViews><sheets><sheet name="Budget" sheetId="1" r:id="rId1"/><sheet name="My notes" sheetId="7" r:id="rId2"/></sheets>`+
			`<definedNames><definedName name="Total">Budget!$B$6</definedName><definedName name="_xlnm.Print_Area" localSheetId="1">'My notes'!$A$1:$B$9</definedName></definedNames><calcPr calcId="191029"/></workbook>`,
		"xl/_rels/workbook.xml.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="`+testRelation+`worksheet" Target="/xl/worksheets/sheet2.xml"/><Relationship Id="rId3" Type="`+testRelation+`styles" Target="styles.xml"/><Relationship Id="rId4" Type="`+testRelation+`sharedStrings" Target="sharedStrings.xml"/><Relationship Id="rId5" Type="`+testRelation+`calcChain" Target="calcChain.xml"/></Relationships>`,
		"xl/worksheets/sheet1.xml", testBudget,
		"xl/worksheets/_rels/sheet1.xml.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`drawing" Target="../drawings/drawing1.xml"/><Relationship Id="rId2" Type="`+testRelation+`vmlDrawing" Target="../drawings/vmlDrawing1.vml"/><Relationship Id="rId3" Type="`+testRelation+`comments" Target="../comments1.xml"/></Relationships>`,
		"xl/worksheets/sheet2.xml", xmlHead+`<worksheet `+testMain+`><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Kind</t></is></c><c r="B1" t="inlineStr"><is><t>Sum</t></is></c><c r="D1"><f>Budget!B6+Total</f><v>2500</v></c><c r="E1"><f>D1/10</f><v>250</v></c></row><row r="2"><c r="A2"><v>1</v></c><c r="B2"><f>Budget!C2</f><v>2400</v></c></row><row r="3"><c r="A3"><v>2</v></c><c r="B3"><v>5</v></c></row></sheetData><tableParts count="1"><tablePart r:id="rId1"/></tableParts></worksheet>`,
		"xl/worksheets/_rels/sheet2.xml.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`table" Target="../tables/table1.xml"/></Relationships>`,
		"xl/tables/table1.xml", xmlHead+`<table `+testMain+` id="1" name="Kinds" displayName="Kinds" ref="A1:B3" totalsRowShown="0"><autoFilter ref="A1:B3"/><tableColumns count="2"><tableColumn id="1" name="Kind"/><tableColumn id="2" name="Sum"/></tableColumns></table>`,
		"xl/styles.xml", xmlHead+`<styleSheet `+testMain+`><numFmts count="1"><numFmt numFmtId="164" formatCode="#,##0.00"/></numFmts><fonts count="2"><font/><font><b/></font></fonts><fills count="1"><fill/></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0"/><xf numFmtId="164" fontId="1" applyNumberFormat="1"><alignment horizontal="center"/></xf><xf numFmtId="49" fontId="0"/></cellXfs></styleSheet>`,
		"xl/sharedStrings.xml", xmlHead+`<sst `+testMain+` count="5" uniqueCount="5"><si><t>What</t></si><si><t>Paid</t></si><si><t>Twice</t></si><si><t>Rent secret</t></si><si><r><rPr><b/></rPr><t xml:space="preserve">All </t></r><r><t>&amp; more</t></r><rPh sb="0" eb="1"><t>spoken</t></rPh></si></sst>`,
		"xl/calcChain.xml", xmlHead+`<calcChain `+testMain+`><c r="C2" i="1"/></calcChain>`,
		"xl/drawings/drawing1.xml", xmlHead+`<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"><xdr:twoCellAnchor><xdr:from><xdr:col>4</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>3</xdr:row><xdr:rowOff>5</xdr:rowOff></xdr:from><xdr:to><xdr:col>9</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>12</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to><xdr:clientData/></xdr:twoCellAnchor></xdr:wsDr>`,
		"xl/drawings/_rels/drawing1.xml.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`chart" Target="../charts/chart1.xml"/></Relationships>`,
		"xl/charts/chart1.xml", xmlHead+`<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:val><c:numRef><c:f>Budget!$B$2:$B$4</c:f></c:numRef></c:val></c:chartSpace>`,
		"xl/comments1.xml", xmlHead+`<comments `+testMain+`><authors><author/></authors><commentList><comment ref="B3" authorId="0"><text><t>why</t></text></comment></commentList></comments>`,
		"xl/drawings/vmlDrawing1.vml", `<xml xmlns:v="urn:schemas-microsoft-com:vml" xmlns:x="urn:schemas-microsoft-com:office:excel"><v:shape id="a"><x:ClientData ObjectType="Note"><x:Row>2</x:Row><x:Column>1</x:Column></x:ClientData></v:shape></xml>`,
		"customXml/item1.xml", `<kept by="another program"/>`,
	)
}

func openBook(t testing.TB, content []byte) *Workbook {
	file, err := Open("Budget.xlsx", content, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	book := file.(*Workbook)
	book.now = func() time.Time { return time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC) }
	return book
}

// The sheet as lines of cells, with "'" and "=" where they are typed so and what formulas give.
func showSheet(book *Workbook, id int) string {
	rows, columns := book.Size(id)
	out := strings.Builder{}
	for i := range rows {
		for j := range columns {
			input, result := book.Input(id, i, j)
			if out.WriteString(input); result != "" {
				out.WriteString(" -> " + result)
			}
			if j < columns-1 {
				out.WriteString(" | ")
			}
		}
		out.WriteString("\n")
	}
	return out.String()
}

func showBook(book *Workbook) string {
	out := strings.Builder{}
	for _, one := range book.Sheets() {
		out.WriteString("[" + one.Name + "]\n" + showSheet(book, one.Id))
	}
	return out.String()
}

func must(t testing.TB, file File, step *Step) {
	t.Helper()
	if err := file.Do(step); err != nil {
		t.Fatalf("%+v: %v", step, err)
	}
}

func contentOf(t testing.TB, file File) []byte {
	t.Helper()
	content, err := file.Content()
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestWorkbookReads(t *testing.T) {
	book := openBook(t, testWorkbook(t))
	wanted := "[Budget]\n" + `What | Paid | Twice | 
Rent secret | 1200 | =B2*2 -> 2400 | =WEBSERVICE("https://example.com/") -> 7
Food | 40.5 | =B3*2 -> 81 | 
 | 9.5 | =B4*2 -> 19 | 
 |  |  | 
All & more | =SUM(B2:B4) -> 1,250.00 | =IF(B6>1000,"much","little") -> much | 
 |  |  | 
[My notes]
Kind | Sum |  | =Budget!B6+Total -> 2500 | =D1/10 -> 250
1 | =Budget!C2 -> 2400 |  |  | 
2 | 5 |  |  | 
`
	if got := showBook(book); got != wanted {
		t.Errorf("%s", got)
	}
	if got := strings.Join(book.KeptIds(), " "); got != "charts comments conditional drawings validation" {
		t.Errorf("kept %s", got)
	}
	if rows, columns := book.Frozen(1); rows != 1 || columns != 0 {
		t.Errorf("frozen %d %d", rows, columns)
	}
	rows := book.Rows(1, 1, 7, 0, 3)
	if cell := rows[0].Cells[1]; cell.Text != "1,200.00" || !cell.IsBold || cell.Align != "center" {
		t.Errorf("%+v", cell)
	}
	if cell := rows[4].Cells[0]; cell.RowCount != 2 || cell.ColumnCount != 1 {
		t.Errorf("%+v", cell)
	}
	if cell := rows[5].Cells[0]; cell.RowCount != 0 {
		t.Errorf("%+v", cell)
	}
	if columns := book.Columns(1, 4); columns[0].Width != 20.5 || columns[2].Width != 12 || columns[3].Width != gridWidth {
		t.Errorf("%+v", columns)
	}
	if content := contentOf(t, book); !bytes.Equal(content, book.original) {
		t.Errorf("a file without a change isn't the same")
	}
}

func TestWorkbookCells(t *testing.T) {
	original := testWorkbook(t)
	book := openBook(t, original)
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 1, Column: 1, Text: "1300"})
	for _, one := range []struct {
		sheet, row, column int
		wanted             string
	}{{1, 1, 2, "2600"}, {1, 5, 1, "1,350.00"}, {2, 0, 3, "2700"}, {2, 0, 4, "270"}, {2, 1, 1, "2600"}} {
		if _, got := book.Input(one.sheet, one.row, one.column); got != one.wanted {
			t.Errorf("%+v: %s", one, got)
		}
	}
	if book.OldCount() != 0 {
		t.Errorf("%d old", book.OldCount())
	}
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 1, Column: 0, Text: "Home"})
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 9, Column: 4, Text: "2026-03-04"})
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 9, Column: 5, Text: "=E10+1"})
	content := contentOf(t, book)
	for name, wanted := range map[string]bool{"xl/worksheets/sheet1.xml": false, "xl/drawings/drawing1.xml": true, "xl/charts/chart1.xml": true, "customXml/item1.xml": true, "xl/tables/table1.xml": true} {
		if got := packedPart(t, content, name) == packedPart(t, original, name); got != wanted {
			t.Errorf("%s: the same %v", name, got)
		}
	}
	written := packedPart(t, content, "xl/worksheets/sheet1.xml")
	for _, wanted := range []string{`<c r="B2" s="1"><v>1300</v></c><c r="C2"><f>B2*2</f><v>2600</v></c>`, `<row r="4"><c r="B4" s="1"><v>9.5</v></c><c r="C4"><f t="shared" si="0"/><v>19</v></c></row>`, `<c r="A2" t="inlineStr"><is><t xml:space="preserve">Home</t></is></c>`, `<row r="10"><c r="E10" s="3"><v>46085</v></c>`, `<dimension ref="A1:F10"/>`, `<row r="1" spans="1:4">`, "\n  <row r=\"2\">"} {
		if !strings.Contains(written, wanted) {
			t.Errorf("%s isn't in %s", wanted, written)
		}
	}
	if strings.Contains(packedPart(t, content, "xl/sharedStrings.xml"), "secret") {
		t.Errorf("a text that was changed is still in the file")
	}
	if packedPart(t, content, "xl/calcChain.xml") != "" || strings.Contains(packedPart(t, content, "[Content_Types].xml"), "calcChain") || strings.Contains(packedPart(t, content, "xl/_rels/workbook.xml.rels"), "calcChain") || !strings.Contains(packedPart(t, content, "xl/workbook.xml"), `fullCalcOnLoad="1"`) {
		t.Errorf("the list of what to work out is still there")
	}
	again := openBook(t, content)
	if got, wanted := showBook(again), showBook(book); got != wanted {
		t.Errorf("read again:\n%s\nshould be\n%s", got, wanted)
	}
	// what can't be worked out keeps its result and is shown as old where it read what changed
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 1, Column: 3, Text: "=WEBSERVICE(A2)"})
	if rows := book.Rows(1, 1, 1, 3, 1); !rows[0].Cells[0].IsOld || book.OldCount() != 1 {
		t.Errorf("%+v", rows[0])
	}
	// one that reads itself is refused
	if err := book.Do(&Step{Op: OpCell, Sheet: 1, Row: 1, Column: 1, Text: "=B6"}); RefusedId(err) != RefusedValue {
		t.Errorf("%v", err)
	}
	for book.Undo() {
	}
	if got, wanted := showBook(book), showBook(openBook(t, original)); got != wanted {
		t.Errorf("taken back:\n%s", got)
	}
	// a circle that was taken back isn't one any more
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 20, Column: 0, Text: "=B21"})
	book.Undo()
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 20, Column: 1, Text: "=A21"})
}

func TestWorkbookRowsAndColumns(t *testing.T) {
	book := openBook(t, testWorkbook(t))
	must(t, book, &Step{Op: OpRows, Sheet: 1, Row: 2, Rows: 2, On: true})
	wanted := `What | Paid | Twice | 
Rent secret | 1200 | =B2*2 -> 2400 | =WEBSERVICE("https://example.com/") -> 7
 |  |  | 
 |  |  | 
Food | 40.5 | =B5*2 -> 81 | 
 | 9.5 | =B6*2 -> 19 | 
 |  |  | 
All & more | =SUM(B2:B6) -> 1,250.00 | =IF(B8>1000,"much","little") -> much | 
 |  |  | 
`
	if got := showSheet(book, 1); got != wanted {
		t.Errorf("%s", got)
	}
	if got, _ := book.Input(2, 0, 3); got != "=Budget!B8+Total" {
		t.Errorf("%s", got)
	}
	if book.OldCount() != 0 {
		t.Errorf("%d old", book.OldCount())
	}
	content := contentOf(t, book)
	for name, parts := range map[string][]string{
		"xl/worksheets/sheet1.xml":    {`<mergeCell ref="A10:C10"/>`, `<mergeCell ref="A8:A9"/>`, `sqref="B2:B6"`, `<formula>B2&gt;$B$8</formula>`, `sqref="A5 A7"`, `<formula1>$A$2:$A$6</formula1>`, `<hyperlink ref="A8" location="Budget!B8"/>`, `<brk id="6"`, `<autoFilter ref="A1:C6"/>`, `activeCell="B6" sqref="B6"`, `<dimension ref="A1:D9"/>`, `ySplit="1"`, `<row r="8" ht="30" customHeight="1">`},
		"xl/drawings/drawing1.xml":    {`<xdr:row>5</xdr:row>`, `<xdr:row>14</xdr:row>`, `<xdr:col>4</xdr:col>`},
		"xl/charts/chart1.xml":        {`Budget!$B$2:$B$6`},
		"xl/comments1.xml":            {`<comment ref="B5"`},
		"xl/drawings/vmlDrawing1.vml": {`<x:Row>4</x:Row>`},
		"xl/workbook.xml":             {`<definedName name="Total">Budget!$B$8</definedName>`, `'My notes'!$A$1:$B$9`},
	} {
		for _, wanted := range parts {
			if got := packedPart(t, content, name); !strings.Contains(got, wanted) {
				t.Errorf("%s: %s isn't in %s", name, wanted, got)
			}
		}
	}
	must(t, book, &Step{Op: OpRows, Sheet: 1, Row: 4, Rows: 1})
	if got, result := book.Input(1, 6, 1); got != "=SUM(B2:B5)" || result != "1,209.50" {
		t.Errorf("%s %s", got, result)
	}
	if got := packedPart(t, contentOf(t, book), "xl/comments1.xml"); strings.Contains(got, "why") {
		t.Errorf("the comment of a row that went is still there")
	}
	must(t, book, &Step{Op: OpColumns, Sheet: 1, Column: 1, Columns: 1})
	if got, result := book.Input(1, 1, 1); got != "=#REF!*2" || result != "#REF!" {
		t.Errorf("%s %s", got, result)
	}
	if got, _ := book.Input(2, 1, 1); got != "=Budget!B2" {
		t.Errorf("%s", got)
	}
	// a table's names stay, and its columns
	for _, step := range []*Step{{Op: OpRows, Sheet: 2, Row: 0, Rows: 1}, {Op: OpColumns, Sheet: 2, Column: 1, Columns: 1, On: true}, {Op: OpRows, Sheet: 2, Row: 1, Rows: 2}, {Op: OpRows, Sheet: 2, Row: gridRowMost - 1, Rows: 2}} {
		if err := book.Do(step); RefusedId(err) == "" {
			t.Errorf("%+v: %v", step, err)
		}
	}
	must(t, book, &Step{Op: OpRows, Sheet: 2, Row: 2, Rows: 1, On: true})
	if got := packedPart(t, contentOf(t, book), "xl/tables/table1.xml"); strings.Count(got, `ref="A1:B4"`) != 2 {
		t.Errorf("%s", got)
	}
	for book.Undo() {
	}
	if got, wanted := showBook(book), showBook(openBook(t, testWorkbook(t))); got != wanted {
		t.Errorf("taken back:\n%s", got)
	}
}

func TestWorkbookSheets(t *testing.T) {
	book := openBook(t, testWorkbook(t))
	for _, name := range []string{"", "budget", "a/b", "'a", strings.Repeat("x", 32), "History"} {
		if err := book.Do(&Step{Op: OpAddSheet, Text: name}); RefusedId(err) != RefusedName {
			t.Errorf("%q: %v", name, err)
		}
	}
	must(t, book, &Step{Op: OpAddSheet, Text: "New <one>"})
	must(t, book, &Step{Op: OpCell, Sheet: 3, Row: 0, Column: 0, Text: "=Budget!B6"})
	must(t, book, &Step{Op: OpRenameSheet, Sheet: 1, Text: "It's all"})
	if got, result := book.Input(3, 0, 0); got != "='It''s all'!B6" || result != "1250" {
		t.Errorf("%s %s", got, result)
	}
	content := contentOf(t, book)
	for name, wanted := range map[string]string{"xl/charts/chart1.xml": `'It''s all'!$B$2:$B$4`, "xl/workbook.xml": `<definedName name="Total">'It''s all'!$B$6</definedName>`, "xl/worksheets/sheet2.xml": `<f>'It''s all'!B6+Total</f>`, "xl/worksheets/sheet1.xml": `location="'It''s all'!B6"`} {
		if got := packedPart(t, content, name); !strings.Contains(got, wanted) {
			t.Errorf("%s: %s isn't in %s", name, wanted, got)
		}
	}
	if got, wanted := showBook(openBook(t, content)), showBook(book); got != wanted {
		t.Errorf("read again:\n%s\nshould be\n%s", got, wanted)
	}
	must(t, book, &Step{Op: OpRemoveSheet, Sheet: 1})
	if got, result := book.Input(2, 0, 3); got != "=#REF!+Total" || result != "#REF!" {
		t.Errorf("%s %s", got, result)
	}
	content = contentOf(t, book)
	for _, name := range []string{"xl/worksheets/sheet1.xml", "xl/worksheets/_rels/sheet1.xml.rels", "xl/charts/chart1.xml", "xl/comments1.xml", "xl/drawings/drawing1.xml"} {
		if packedPart(t, content, name) != "" {
			t.Errorf("%s is still there", name)
		}
	}
	if got := packedPart(t, content, "xl/workbook.xml"); !strings.Contains(got, `localSheetId="0"`) || !strings.Contains(got, `activeTab="0"`) {
		t.Errorf("%s", got)
	}
	if packedPart(t, content, "customXml/item1.xml") == "" {
		t.Errorf("a part that nothing leads to went as well")
	}
	openBook(t, content)
	must(t, book, &Step{Op: OpRemoveSheet, Sheet: 3})
	if err := book.Do(&Step{Op: OpRemoveSheet, Sheet: 2}); RefusedId(err) != RefusedShape {
		t.Errorf("%v", err)
	}
	for book.Undo() {
	}
	if got, wanted := showBook(book), showBook(openBook(t, testWorkbook(t))); got != wanted {
		t.Errorf("taken back:\n%s", got)
	}
}

func TestWorkbookTableNames(t *testing.T) {
	book := openBook(t, testWorkbook(t))
	must(t, book, &Step{Op: OpCell, Sheet: 2, Row: 0, Column: 1, Text: "2026"})
	if got := packedPart(t, contentOf(t, book), "xl/tables/table1.xml"); !strings.Contains(got, `name="2026"`) {
		t.Errorf("%s", got)
	}
	for _, text := range []string{"", "kind"} {
		if err := book.Do(&Step{Op: OpCell, Sheet: 2, Row: 0, Column: 1, Text: text}); RefusedId(err) != RefusedName {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// Makes a number of changes, and checks what always holds.
func checkBook(t testing.TB, content []byte, steps []*Step) {
	limits := DefaultLimits()
	limits.PartByteCount, limits.CellCount, limits.WorkCount = 1<<20, 20000, 200000
	file, err := Open("x.xlsx", content, limits)
	if err != nil {
		return
	}
	book := file.(*Workbook)
	book.now = func() time.Time { return time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC) }
	first := showBook(book)
	states := []string{first}
	for _, step := range steps {
		before := showBook(book)
		if err := book.Do(step); err != nil {
			if after := showBook(book); after != before {
				t.Fatalf("a refused %+v changed\n%s to\n%s", step, before, after)
			}
			continue
		}
		states = append(states, showBook(book))
		if step.Op == OpCell && !strings.HasPrefix(step.Text, "'") && !strings.HasPrefix(step.Text, "=") {
			if got, _ := book.Input(step.Sheet, step.Row, step.Column); (got == "") != (step.Text == "") {
				t.Fatalf("%+v gave %q", step, got)
			}
		}
	}
	written, err := book.Content()
	if err != nil {
		t.Fatalf("after %s: %v", book.Steps(), err)
	}
	if again, err := Open("x.xlsx", written, limits); err != nil {
		t.Fatalf("after %s: %v", book.Steps(), err)
	} else if got, wanted := showBook(again.(*Workbook)), showBook(book); got != wanted && !book.isLost {
		t.Fatalf("after %s, read again:\n%s\nshould be\n%s", book.Steps(), got, wanted)
	}
	replayed, _ := Open("x.xlsx", content, limits)
	replayed.(*Workbook).now = book.now
	if err := Replay(replayed, book.Steps(), limits); err != nil {
		t.Fatalf("%s again: %v", book.Steps(), err)
	}
	if got, wanted := showBook(replayed.(*Workbook)), showBook(book); got != wanted {
		t.Fatalf("%s again:\n%s\nshould be\n%s", book.Steps(), got, wanted)
	}
	count := 0
	for i := len(states) - 1; i > 0 && book.Undo(); i -= 1 {
		count += 1
		if got := showBook(book); got != states[i-1] {
			t.Fatalf("after %d undone of %s:\n%s\nshould be\n%s", count, book.Steps(), got, states[i-1])
		}
	}
	for i := len(states) - count; i < len(states) && book.Redo(); i += 1 {
		if got := showBook(book); got != states[i] {
			t.Fatalf("made again, %s:\n%s\nshould be\n%s", book.Steps(), got, states[i])
		}
	}
}

func randomBookSteps(random *mathrand.Rand, count int) []*Step {
	texts := []string{"", "1", "2.5", "x", "'7", "=A1", "=B2+1", "=SUM(A1:C5)", "=Budget!B2&\"a\"", "3/4/2026", "50%", "=1/0", "=NOW()", "=IF(A2>1,B1,C9)", "a\tb", "=SUM(B:B)", "TRUE", " <&>\" "}
	steps := []*Step{}
	for range count {
		step := &Step{Op: OpCell, Sheet: 1 + random.IntN(3), Row: random.IntN(9), Column: random.IntN(6), Text: texts[random.IntN(len(texts))]}
		switch random.IntN(12) {
		case 0, 1:
			*step = Step{Op: OpRows, Sheet: step.Sheet, Row: step.Row, Rows: 1 + random.IntN(3), On: random.IntN(2) == 0}
		case 2:
			*step = Step{Op: OpColumns, Sheet: step.Sheet, Column: step.Column, Columns: 1 + random.IntN(2), On: random.IntN(2) == 0}
		case 3:
			step.Op, step.Text = OpCells, "1\t=A1\n\"a\nb\"\t'5"
		case 4:
			*step = Step{Op: OpClear, Sheet: step.Sheet, Row: step.Row, Column: step.Column, Rows: 1 + random.IntN(3), Columns: 1 + random.IntN(3)}
		case 5:
			*step = Step{Op: OpAddSheet, Text: []string{"New", "It's", "Budget 2"}[random.IntN(3)]}
		case 6:
			*step = Step{Op: OpRenameSheet, Sheet: step.Sheet, Text: []string{"Data", "My notes", "A1", "Ü 2"}[random.IntN(4)]}
		case 7:
			if random.IntN(3) == 0 {
				*step = Step{Op: OpRemoveSheet, Sheet: step.Sheet}
			}
		}
		steps = append(steps, step)
	}
	return steps
}

func TestWorkbookRandomChanges(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(5, 1593))
	content := testWorkbook(t)
	for range 150 {
		checkBook(t, content, randomBookSteps(random, 1+random.IntN(12)))
	}
}

// A sheet and texts that somebody made to harm.
func FuzzWorkbook(f *testing.F) {
	f.Add(testBudget, `<sst><si><t>a</t></si></sst>`, uint64(1))
	f.Add(`<worksheet><sheetData><row><c><v>1</v></c><c><f>A1</f></c></row><row><c t="s"><v>0</v></c></row></sheetData></worksheet>`, `<sst><si/><si><t>_x0041_</t></si></sst>`, uint64(2))
	f.Add(`<x:worksheet xmlns:x="a"><x:sheetData/></x:worksheet>`, `<sst/>`, uint64(3))
	f.Add(`<worksheet><sheetData><row r="1048576"><c r="XFD1048576"><f t="array" ref="A1:B2">SUM(1)</f></c></row></sheetData><mergeCells><mergeCell ref="A1:XFD1048576"/></mergeCells></worksheet>`, `<sst/>`, uint64(4))
	f.Add(`<worksheet><sheetData><row><c t="s"><v>0</v></c><c><f>A1&amp;A1</f></c><c><f>REPT(B1,900)&amp;TEXT(B1,";;;@@")</f></c><c><f>SUMPRODUCT(--(A1:C1&amp;C1=B1))+COUNTIF(A1:C1,"*a?")</f></c></row></sheetData></worksheet>`, `<sst><si><t>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</t></si></sst>`, uint64(5))
	f.Fuzz(func(t *testing.T, sheet string, shared string, seed uint64) {
		defer endless(sheet, shared, seed)()
		content := zipOf(t,
			"_rels/.rels", testRelations+`<Relationship Id="a" Type="x/officeDocument" Target="xl/workbook.xml"/></Relationships>`, "[Content_Types].xml", `<Types/>`,
			"xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Budget" sheetId="1" r:id="b"/></sheets></workbook>`,
			"xl/_rels/workbook.xml.rels", testRelations+`<Relationship Id="b" Type="x/worksheet" Target="s.xml"/><Relationship Id="c" Type="x/sharedStrings" Target="t.xml"/></Relationships>`,
			"xl/s.xml", sheet, "xl/t.xml", shared)
		limits := DefaultLimits()
		if file, err := Open("x.xlsx", content, limits); err == nil {
			if rows, columns := file.(*Workbook).Size(1); rows*columns > 3000 {
				// showing it whole is what takes long
				return
			}
		}
		random := mathrand.New(mathrand.NewPCG(seed, 9))
		checkBook(t, content, randomBookSteps(random, 6))
	})
}

func TestOfficeFilesMadeToHarm(t *testing.T) {
	relations := testRelations + `<Relationship Id="a" Type="x/officeDocument" Target="xl/workbook.xml"/></Relationships>`
	for name, one := range map[string]struct {
		content []byte
		wanted  string
	}{
		"a document type":  {zipOf(t, "_rels/.rels", `<!DOCTYPE a [<!ENTITY b "c">]>`+relations, "xl/workbook.xml", `<workbook/>`), ReadOnlyDamaged},
		"much from little": {zipOf(t, "_rels/.rels", relations, "xl/workbook.xml", `<workbook/>`+strings.Repeat(" ", 100<<20)), ReadOnlyTooLarge},
		"two of one name":  {zipOf(t, "_rels/.rels", relations, "xl/workbook.xml", `<workbook/>`, "XL/workbook.xml", `<workbook/>`), ReadOnlyDamaged},
		"signed":           {zipOf(t, "_rels/.rels", relations, "xl/workbook.xml", `<workbook/>`, "_xmlsignatures/sig1.xml", `<a/>`), ReadOnlySigned},
		"nested":           {zipOf(t, "_rels/.rels", relations, "xl/workbook.xml", strings.Repeat("<a>", 5000)+strings.Repeat("</a>", 5000)), ReadOnlyDamaged},
		"not a zip":        {[]byte("PK\x03\x04 and nothing more"), ReadOnlyDamaged},
		"a password":       {append([]byte{0xd0, 0xcf, 0x11, 0xe0}, make([]byte, 600)...), ReadOnlyPassword},
	} {
		file, err := Open("x.xlsx", one.content, DefaultLimits())
		if err == nil || file != nil || ReadOnlyId(err) != one.wanted {
			t.Errorf("%s: %v %v", name, file, err)
		}
	}
}

// A sheet as large as people have them opens, changes and is written in a time that a screen can wait.
func TestWorkbookLarge(t *testing.T) {
	sheet := strings.Builder{}
	sheet.WriteString(`<worksheet><sheetData>`)
	for i := range 20000 {
		row := formatInt(i + 1)
		sheet.WriteString(`<row r="` + row + `"><c r="A` + row + `"><v>` + row + `</v></c><c r="B` + row + `"><f>A` + row + `*2+$A$1</f><v>1</v></c><c r="C` + row + `"><f>SUM(A$1:A` + row + `)</f><v>1</v></c></row>`)
	}
	sheet.WriteString(`</sheetData></worksheet>`)
	content := zipOf(t, "_rels/.rels", testRelations+`<Relationship Id="a" Type="x/officeDocument" Target="xl/workbook.xml"/></Relationships>`, "[Content_Types].xml", `<Types/>`,
		"xl/workbook.xml", `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Budget" sheetId="1" r:id="b"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels", testRelations+`<Relationship Id="b" Type="x/worksheet" Target="s.xml"/></Relationships>`, "xl/s.xml", sheet.String())
	start := time.Now()
	lap := func(what string) {
		t.Logf("%s: %v", what, time.Since(start))
		start = time.Now()
	}
	book := openBook(t, content)
	lap("open")
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 19000, Column: 0, Text: "5"})
	lap("a cell")
	must(t, book, &Step{Op: OpCell, Sheet: 1, Row: 0, Column: 0, Text: "5"})
	lap("a cell that all read")
	if !book.isLost {
		t.Logf("all of it was worked out")
	}
	must(t, book, &Step{Op: OpRows, Sheet: 1, Row: 5, Rows: 1, On: true})
	lap("a row")
	contentOf(t, book)
	lap("content")
	for book.Undo() {
	}
	lap("undo")
	if _, got := book.Input(1, 19999, 2); got != "1" {
		t.Errorf("%s", got)
	}
}
