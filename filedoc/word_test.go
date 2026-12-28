package filedoc

import (
	"bytes"
	mathrand "math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

const (
	testWord = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"`
	testBody = `<w:p w:rsidR="00A1"><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:bookmarkStart w:id="0" w:name="_Toc1"/><w:r><w:t>A plan</w:t></w:r><w:bookmarkEnd w:id="0"/></w:p>` +
		`<w:p><w:r><w:t xml:space="preserve">Some </w:t></w:r><w:r><w:rPr><w:b/><w:color w:val="FF0000"/></w:rPr><w:t>bold</w:t></w:r><w:proofErr w:type="spellStart"/><w:r><w:t xml:space="preserve"> &amp; plain, </w:t><w:tab/><w:t>a </w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/></w:rPr><w:t>link</w:t></w:r></w:hyperlink><w:r><w:t>.</w:t></w:r></w:p>` +
		`<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>first</w:t></w:r></w:p>` +
		`<w:p><w:pPr><w:numPr><w:ilvl w:val="1"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>deeper</w:t></w:r></w:p>` +
		`<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>second</w:t></w:r></w:p>` +
		`<w:tbl><w:tblPr/><w:tblGrid><w:gridCol w:w="100"/><w:gridCol w:w="200"/></w:tblGrid><w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:tcPr><w:tcW w:w="100"/></w:tcPr><w:p><w:r><w:t>Name</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Sum</w:t></w:r></w:p><w:p><w:r><w:t>in EUR</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p/></w:tc><w:tc><w:p><w:r><w:t>5</w:t></w:r></w:p></w:tc></w:tr></w:tbl>` +
		`<w:p><w:r><w:t>Seen by </w:t></w:r><w:ins w:id="1" w:author="Somebody"><w:r><w:t>two</w:t></w:r></w:ins><w:del w:id="2" w:author="Somebody"><w:r><w:delText>secret</w:delText></w:r></w:del><w:r><w:t xml:space="preserve"> people on </w:t></w:r><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText>DATE</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>Monday</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r><w:r><w:footnoteReference w:id="2"/></w:r></w:p>` +
		`<w:p><w:r><w:drawing><wp:inline><wp:extent cx="952500" cy="476250"/><wp:docPr id="1" name="p" descr="A cat"/><a:graphic><a:graphicData><pic:pic><pic:blipFill><a:blip r:embed="rId6"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>` +
		`<w:sdt><w:sdtPr><w:docPartObj><w:docPartGallery w:val="Table of Contents"/></w:docPartObj></w:sdtPr><w:sdtContent><w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText>TOC</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>A plan 1</w:t></w:r></w:p><w:p><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p></w:sdtContent></w:sdt>` +
		`<w:p><w:r><w:t>last</w:t></w:r></w:p><w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr>`
)

var testPicture = "\x89PNG\r\n\x1a\nnot really"

func testDocument(t testing.TB, body string) []byte {
	return zipOf(t,
		"[Content_Types].xml", xmlHead+`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>`,
		"_rels/.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`officeDocument" Target="word/document.xml"/></Relationships>`,
		"word/document.xml", xmlHead+`<w:document `+testWord+`><w:body>`+body+`</w:body></w:document>`,
		"word/_rels/document.xml.rels", xmlHead+testRelations+`<Relationship Id="rId1" Type="`+testRelation+`styles" Target="styles.xml"/><Relationship Id="rId2" Type="`+testRelation+`numbering" Target="numbering.xml"/><Relationship Id="rId5" Type="`+testRelation+`hyperlink" Target="https://example.com/a" TargetMode="External"/><Relationship Id="rId6" Type="`+testRelation+`image" Target="media/image1.png"/></Relationships>`,
		"word/styles.xml", xmlHead+`<w:styles `+testWord+`><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/></w:rPr></w:style><w:style w:type="character" w:styleId="Hyperlink"><w:name w:val="Hyperlink"/><w:rPr><w:u w:val="single"/></w:rPr></w:style><w:style w:type="character" w:styleId="Strong"><w:name w:val="Strong"/><w:rPr><w:b/></w:rPr></w:style></w:styles>`,
		"word/numbering.xml", xmlHead+`<w:numbering `+testWord+`><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/></w:lvl><w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="lowerLetter"/><w:lvlText w:val="%1.%2)"/></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>`,
		"word/media/image1.png", testPicture,
		"word/comments.xml", `<w:comments `+testWord+`/>`,
	)
}

func openDocument(t testing.TB, content []byte) *WordDocument {
	t.Helper()
	file, err := Open("Plan.docx", content, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return file.(*WordDocument)
}

func bodyOf(t testing.TB, document *WordDocument) string {
	t.Helper()
	whole := packedPart(t, contentOf(t, document), "word/document.xml")
	_, body, _ := strings.Cut(whole, "<w:body>")
	return strings.TrimSuffix(body, "</w:body></w:document>")
}

func TestWordReads(t *testing.T) {
	document := openDocument(t, testDocument(t, testBody))
	wanted := `heading1 i0 q0  false "A plan" 
text0 i0 q0  false "Some bold & plain, \ta link." bold5-9,link22-26https://example.com/a
number0 i0 q0 1. false "first" 
number0 i1 q0 1.a) false "deeper" 
number0 i0 q0 2. false "second" 
table0 i0 q0  false ""  ["Name" ] ["Sum\nin EUR" ] / ["" ] ["5" ] /
text0 i0 q0  false "Seen by two people on Monday￼" kept8-11,kept22-28,kept28-31
picture0 i0 q0  false "" 
text0 i0 q0  false "A plan 1" 
text0 i0 q0  false "" 
text0 i0 q0  false "last" `
	if got := showRows(document.Rows()); got != wanted {
		t.Errorf("%s", got)
	}
	if got := strings.Join(document.KeptIds(), " "); got != "changes comments fields notes" {
		t.Errorf("kept %s", got)
	}
	row := document.Rows()[7]
	if row.Picture != "word/media/image1.png" || row.Words != "A cat" || row.Width != 100 || row.Height != 50 {
		t.Errorf("%+v", row)
	}
	if data, err := document.PagePicture(row.Picture); err != nil || string(data) != testPicture {
		t.Errorf("%v", err)
	}
	if document.Rows()[8].CanEdit || document.Rows()[9].CanEdit {
		t.Errorf("a table of contents can be changed")
	}
	if !bytes.Equal(contentOf(t, document), document.original) {
		t.Errorf("a file without a change isn't the same")
	}
}

var plainRun = regexp.MustCompile(`<w:r>(<w:rPr>(?:<[^>]*>)*?</w:rPr>)?<w:t>([^<]*)</w:t></w:r>`)

// The XML with runs of one form beside each other as one: a change leaves the runs around it as they were.
func joinedRuns(body string) string {
	body = strings.ReplaceAll(body, ` xml:space="preserve"`, "")
	out := strings.Builder{}
	at := 0
	for {
		first := plainRun.FindStringSubmatchIndex(body[at:])
		if first == nil {
			return out.String() + body[at:]
		}
		form, text, end := "", "", at+first[1]
		if first[2] >= 0 {
			form = body[at+first[2] : at+first[3]]
		}
		text = body[at+first[4] : at+first[5]]
		out.WriteString(body[at : at+first[0]])
		for {
			next := plainRun.FindStringSubmatchIndex(body[end:])
			if next == nil || next[0] != 0 || next[2] >= 0 && body[end+next[2]:end+next[3]] != form || next[2] < 0 && form != "" {
				break
			}
			text += body[end+next[4] : end+next[5]]
			end += next[1]
		}
		out.WriteString("<w:r>" + form + "<w:t>" + text + "</w:t></w:r>")
		at = end
	}
}

func TestWordChanges(t *testing.T) {
	for _, one := range []struct {
		row  int
		step Step
		// what stands in the body after, and what doesn't
		wanted, gone string
	}{
		{1, Step{Op: OpText, Start: 0, End: 4, Text: "Any <x>"}, `<w:p><w:r><w:t xml:space="preserve">Any &lt;x&gt; </w:t></w:r><w:r><w:rPr><w:b/><w:color w:val="FF0000"/></w:rPr><w:t>bold</w:t></w:r><w:r><w:t xml:space="preserve"> &amp; plain, </w:t><w:tab/><w:t>a </w:t></w:r>`, "Some "},
		{1, Step{Op: OpText, Start: 9, End: 9, Text: "er"}, `<w:r><w:rPr><w:b/><w:color w:val="FF0000"/></w:rPr><w:t xml:space="preserve">bolder</w:t></w:r>`, ""},
		{1, Step{Op: OpText, Start: 26, End: 26, Text: "!"}, `link</w:t></w:r></w:hyperlink><w:r><w:t xml:space="preserve">!</w:t></w:r><w:r><w:t>.</w:t></w:r>`, ""},
		{1, Step{Op: OpText, Start: 24, End: 24, Text: "a"}, `<w:hyperlink r:id="rId5"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/></w:rPr><w:t xml:space="preserve">liank</w:t></w:r></w:hyperlink>`, ""},
		{1, Step{Op: OpStyle, Kind: MarkBold, Start: 5, End: 9}, `<w:r><w:rPr><w:color w:val="FF0000"/></w:rPr><w:t xml:space="preserve">bold</w:t></w:r>`, "<w:b/>"},
		{1, Step{Op: OpStyle, Kind: MarkItalic, Start: 0, End: 2, On: true}, `<w:r><w:rPr><w:i/><w:iCs/></w:rPr><w:t xml:space="preserve">So</w:t></w:r><w:r><w:t xml:space="preserve">me </w:t></w:r>`, ""},
		{1, Step{Op: OpLink, Start: 22, End: 26}, `<w:r><w:t xml:space="preserve">link</w:t></w:r><w:r><w:t>.</w:t></w:r>`, "<w:hyperlink"},
		{1, Step{Op: OpLink, Start: 0, End: 4, Text: "https://example.com/?a=1&b=2"}, `<w:hyperlink r:id="rIdUr5"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/></w:rPr><w:t xml:space="preserve">Some</w:t></w:r></w:hyperlink>`, ""},
		{0, Step{Op: OpText, Start: 0, End: 0, Text: "Now "}, `<w:bookmarkStart w:id="0" w:name="_Toc1"/><w:r><w:t xml:space="preserve">Now A plan</w:t></w:r><w:bookmarkEnd w:id="0"/>`, ""},
		{0, Step{Op: OpText, Start: 6, End: 6, Text: "\n"}, `<w:bookmarkEnd w:id="0"/></w:p><w:p></w:p><w:p><w:r><w:t xml:space="preserve">Some`, ""},
		{2, Step{Op: OpText, Start: 2, End: 2, Text: "\n"}, `<w:t xml:space="preserve">fi</w:t></w:r></w:p><w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t xml:space="preserve">rst</w:t>`, ""},
		{3, Step{Op: OpIndent}, `<w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>deeper`, ""},
		{4, Step{Op: OpKind, Kind: RowHeading, Level: 2}, `<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t>second`, ""},
		{4, Step{Op: OpKind, Kind: RowText}, `<w:p><w:r><w:t>second`, ""},
		{1, Step{Op: OpKind, Kind: RowBullet}, `<w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="2"/></w:numPr></w:pPr><w:r><w:t xml:space="preserve">Some`, ""},
		{1, Step{Op: OpJoin}, `<w:bookmarkEnd w:id="0"/><w:r><w:t xml:space="preserve">Some </w:t>`, ""},
		{1, Step{Op: OpRemoveRow}, `<w:bookmarkEnd w:id="0"/></w:p><w:p><w:pPr><w:numPr>`, "plain"},
		{5, Step{Op: OpText, Cell: true, Row: 0, Column: 1, Start: 10, End: 10, Text: "O"}, `<w:t>Sum</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">in EURO</w:t>`, ""},
		{5, Step{Op: OpText, Cell: true, Row: 1, Column: 0, Text: "x\ny"}, `<w:tc><w:p><w:r><w:t xml:space="preserve">x</w:t><w:br/><w:t xml:space="preserve">y</w:t></w:r></w:p></w:tc>`, ""},
		{5, Step{Op: OpTableRow, Row: 2, On: true}, `<w:tr><w:tc><w:p></w:p></w:tc><w:tc><w:p></w:p></w:tc></w:tr></w:tbl>`, ""},
		{5, Step{Op: OpTableColumn, Column: 0}, `<w:tblGrid><w:gridCol w:w="200"/></w:tblGrid><w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:p><w:r><w:t>Sum`, "Name"},
		{6, Step{Op: OpText, Start: 12, End: 18, Text: "men"}, `</w:del><w:r><w:t xml:space="preserve"> men on </w:t></w:r><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText>DATE`, "people"},
		{10, Step{Op: OpAddRow, Kind: RowTable}, `last</w:t></w:r></w:p><w:tbl>`, ""},
		{7, Step{Op: OpRemoveRow}, `</w:r></w:p><w:sdt>`, "drawing"},
	} {
		document := openDocument(t, testDocument(t, testBody))
		step := one.step
		step.Id = document.Rows()[one.row].Id
		must(t, document, &step)
		body := bodyOf(t, document)
		if !strings.Contains(joinedRuns(body), joinedRuns(one.wanted)) || one.gone != "" && strings.Contains(body, one.gone) {
			t.Errorf("%+v gave %s", one.step, body)
		}
		checkDocument(t, document)
		if !document.Undo() || bodyOf(t, document) != testBody {
			t.Errorf("%+v isn't taken back", one.step)
		}
	}
	document := openDocument(t, testDocument(t, testBody))
	for _, one := range []struct {
		row  int
		step Step
	}{{8, Step{Op: OpText, Text: "x"}}, {8, Step{Op: OpRemoveRow}}, {6, Step{Op: OpText, Start: 9, End: 10}}, {6, Step{Op: OpText, Start: 23, End: 23, Text: "x"}}, {1, Step{Op: OpLink, Start: 0, End: 2, Text: "javascript:alert(1)"}}, {5, Step{Op: OpText, Cell: true, Column: 1, Start: 1, End: 6}}, {1, Step{Op: OpText, Start: 400, End: 400}}, {1, Step{Op: OpText, Text: "\x01"}}} {
		step := one.step
		step.Id = document.Rows()[one.row].Id
		if err := document.Do(&step); RefusedId(err) == "" || document.IsChanged() {
			t.Errorf("%+v: %v", one.step, err)
		}
	}
}

func TestWordTyping(t *testing.T) {
	document := openDocument(t, testDocument(t, `<w:p/><w:sectPr/>`))
	id := document.Rows()[0].Id
	type_ := func(text string) {
		for _, letter := range text {
			id, at := document.Focus()
			must(t, document, &Step{Op: OpText, Id: id, Start: at, End: at, Text: string(letter)})
		}
	}
	document.focusId = id
	type_("ab ")
	must(t, document, &Step{Op: OpStyle, Kind: MarkBold, Id: id, Start: 3, End: 3, On: true})
	type_("cd")
	must(t, document, &Step{Op: OpStyle, Kind: MarkBold, Id: id, Start: 5, End: 5})
	type_(" e\nf")
	wanted := `<w:p><w:r><w:t xml:space="preserve">ab </w:t></w:r><w:r><w:rPr><w:b/><w:bCs/></w:rPr><w:t xml:space="preserve">cd</w:t></w:r><w:r><w:t xml:space="preserve"> e</w:t></w:r></w:p><w:p><w:r><w:t xml:space="preserve">f</w:t></w:r></w:p><w:sectPr/>`
	if got := bodyOf(t, document); got != wanted {
		t.Errorf("%s", got)
	}
	checkDocument(t, document)
	// a selection over rows goes, by one step of undo
	rows := document.Rows()
	must(t, document, &Step{Op: OpReplace, Id: rows[1].Id, Start: 1, To: rows[0].Id, End: 4, Text: "-"})
	if got := document.Rows(); len(got) != 1 || got[0].Text != "ab c-" {
		t.Errorf("%s", showRows(got))
	}
	document.Undo()
	if got := bodyOf(t, document); got != wanted {
		t.Errorf("%s", got)
	}
}

// A row that is another than before is newer than every row that was shown, from the first change on, and also where undo
// brought it back.
func TestWordRowRevisions(t *testing.T) {
	document := openDocument(t, testDocument(t, `<w:p><w:r><w:t>One</w:t></w:r></w:p><w:p><w:r><w:t>Two</w:t></w:r></w:p>`))
	id := document.Rows()[1].Id
	newest := document.Rows()[1].Revision
	for _, one := range []struct {
		name, text string
		act        func() bool
	}{
		{"the first change", "Two!", func() bool { return document.Do(&Step{Op: OpText, Id: id, Start: 3, End: 3, Text: "!"}) == nil }},
		{"undo", "Two", document.Undo},
		{"redo", "Two!", document.Redo},
		{"a change that is refused", "Two!", func() bool { return document.Do(&Step{Op: OpText, Id: id, Start: 9, End: 9, Text: "x"}) != nil }},
		{"the next change", "Two", func() bool { return document.Do(&Step{Op: OpText, Id: id, Start: 3, End: 4}) == nil }},
	} {
		if !one.act() {
			t.Fatalf("%s: it went another way", one.name)
		}
		row := document.Rows()[1]
		isRefused := strings.Contains(one.name, "refused")
		if row.Id != id || row.Text != one.text || row.Revision < newest || row.Revision == newest && !isRefused {
			t.Errorf("%s: the row is %q of revision %d, after %d", one.name, row.Text, row.Revision, newest)
		}
		newest = row.Revision
		if first := document.Rows()[0]; first.Text != "One" || first.Revision != 0 {
			t.Errorf("%s: a row that nobody changed is %q of revision %d", one.name, first.Text, first.Revision)
		}
	}
}

// What holds after every change: the file opens again as what is on the screen, and its steps give the same file.
func checkDocument(t testing.TB, document *WordDocument) {
	t.Helper()
	content := contentOf(t, document)
	again, err := Open("x.docx", content, document.limits)
	if err != nil {
		t.Fatalf("after %s: %v", document.Steps(), err)
	}
	shown := showRows(document.Rows())
	if got := showRows(again.(*WordDocument).Rows()); got != shown {
		t.Fatalf("after %s, read again\n%s\nshould be\n%s", document.Steps(), got, shown)
	}
	replayed, err := Open("x.docx", document.original, document.limits)
	if err != nil {
		t.Fatal(err)
	}
	if err := Replay(replayed, document.Steps(), document.limits); err != nil {
		t.Fatalf("%s again: %v", document.Steps(), err)
	}
	if got := showRows(replayed.(*WordDocument).Rows()); got != shown {
		t.Fatalf("%s again\n%s\nshould be\n%s", document.Steps(), got, shown)
	}
}

func randomWordStep(random *mathrand.Rand, rows []*PageRow) *Step {
	texts := []string{"a", " ", "word", "\n", "\u2028", "\t", "é", "<&>", "", "", "x\ny", hyphenSoft}
	kinds := []string{RowText, RowHeading, RowBullet, RowNumber, RowTable, RowLine}
	row := rows[random.IntN(len(rows))]
	step := &Step{Op: []string{OpText, OpText, OpText, OpText, OpStyle, OpLink, OpKind, OpIndent, OpJoin, OpAddRow, OpRemoveRow, OpTableRow, OpTableColumn, OpReplace}[random.IntN(14)], Id: row.Id, On: random.IntN(2) == 0}
	text := row.Text
	if len(row.Cells) > 0 {
		step.Cell, step.Row, step.Column = true, random.IntN(len(row.Cells)), random.IntN(len(row.Cells[0]))
		text = row.Cells[step.Row][step.Column].Text
	}
	place := func(text string) int {
		at := random.IntN(len(text) + 1)
		for !(styled{text: text}).fits(at, at) {
			at -= 1
		}
		return at
	}
	step.Start = place(text)
	step.End = max(step.Start, place(text[:min(len(text), step.Start+5)]))
	switch step.Op {
	case OpText:
		step.Text = texts[random.IntN(len(texts))]
	case OpStyle:
		step.Kind = []string{MarkBold, MarkItalic, MarkStrike, MarkUnderline}[random.IntN(4)]
	case OpLink:
		step.Text = []string{"", "https://example.com/1", "#place", "mailto:a@example.com"}[random.IntN(4)]
	case OpKind, OpAddRow:
		step.Kind, step.Level = kinds[random.IntN(len(kinds))], 1+random.IntN(6)
	case OpReplace:
		other := rows[random.IntN(len(rows))]
		step.Cell = false
		step.To, step.End, step.Text = other.Id, place(other.Text), texts[random.IntN(len(texts))]
		if !other.isWritten() {
			step.End = random.IntN(2)
		}
		if !row.isWritten() {
			step.Start = random.IntN(2)
		}
	}
	return step
}

func TestWordRandomChanges(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(13, 1593))
	content := testDocument(t, testBody)
	made, all := map[string]int{}, map[string]int{}
	for range 60 {
		document := openDocument(t, content)
		states := []string{showRows(document.Rows())}
		for range 30 {
			step := randomWordStep(random, document.Rows())
			before := bodyOf(t, document)
			all[step.Op] += 1
			if err := document.Do(step); err != nil {
				if row, _ := rowOf(document.Rows(), step.Id); step.Op == OpText && row.CanEdit && !row.styled().touchesKept(step.Start, step.End) && all[step.Op]-made[step.Op] < 40 {
					t.Logf("refused %s: %q at %d-%d (cell %v %d,%d) of %s", RefusedId(err), step.Text, step.Start, step.End, step.Cell, step.Row, step.Column, showRows([]*PageRow{row}))
				}
				if bodyOf(t, document) != before {
					t.Fatalf("a refused %+v changed the file", step)
				}
				continue
			}
			made[step.Op] += 1
			if document.IsChanged() {
				checkDocument(t, document)
			}
			if len(document.done) == len(states) {
				states = append(states, showRows(document.Rows()))
			} else {
				states[len(document.done)] = showRows(document.Rows())
			}
		}
		for i := len(document.done) - 1; i >= 0; i -= 1 {
			document.Undo()
			if got := showRows(document.Rows()); got != states[i] {
				t.Fatalf("taken back to %d\n%s\nshould be\n%s", i, got, states[i])
			}
		}
		for i := 1; document.Redo(); i += 1 {
			if got := showRows(document.Rows()); got != states[i] {
				t.Fatalf("made again to %d\n%s\nshould be\n%s", i, got, states[i])
			}
		}
	}
	t.Logf("made %v of %v", made, all)
	if made[OpText]*100 < all[OpText]*60 {
		t.Fatalf("too many changes are refused: %v of %v", made, all)
	}
}

func FuzzWord(f *testing.F) {
	f.Add(testBody, uint64(1))
	f.Add(`<w:p><w:r><w:t>a</w:t><w:br w:type="page"/><w:t>b</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p/></w:tc></w:tr><w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc><w:tc><w:tbl/><w:p/></w:tc></w:tr></w:tbl>`, uint64(2))
	f.Add(`<w:p><w:pPr><w:sectPr/></w:pPr><w:r><w:rPr><w:vanish/><w:rStyle w:val="Strong"/></w:rPr><w:t>a</w:t></w:r></w:p><w:customXml><w:p/></w:customXml><w:altChunk r:id="a"/><w:p><w:fldSimple w:instr="PAGE"><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p>`, uint64(3))
	f.Fuzz(func(t *testing.T, body string, seed uint64) {
		defer endless(body, seed)()
		if len(body) > 20000 {
			return
		}
		limits := DefaultLimits()
		limits.RowCount, limits.CellCount = 2000, 2000
		content := testDocument(t, body)
		file, err := Open("x.docx", content, limits)
		if err != nil {
			return
		}
		document := file.(*WordDocument)
		random := mathrand.New(mathrand.NewPCG(seed, 3))
		first := showRows(document.Rows())
		for range 8 {
			if len(document.Rows()) == 0 {
				break
			}
			if document.Do(randomWordStep(random, document.Rows())) == nil && document.IsChanged() {
				checkDocument(t, document)
			}
		}
		for document.Undo() {
		}
		if got := showRows(document.Rows()); got != first {
			t.Fatalf("taken back\n%s\nshould be\n%s", got, first)
		}
	})
}
