package filedoc

import (
	"bytes"
	mathrand "math/rand/v2"
	"strings"
	"testing"
)

func textOfFile(t testing.TB, file File) string {
	t.Helper()
	text, ok, err := Text(file)
	if err != nil || !ok {
		t.Fatalf("no text: %v", err)
	}
	return text
}

const testWordText = `# A plan
Some **bold** \& plain, 	a [link](https://example.com/a).
1. first
  1. deeper
2. second
| Name | Sum<br>in EUR |
|---|---|
|  | 5 |
Seen by two people on Monday￼
![A cat](word/media/image1.png)
A plan 1

last
`

func TestTextOfDocument(t *testing.T) {
	content := testDocument(t, testBody)
	document := openDocument(t, content)
	if got := textOfFile(t, document); got != testWordText {
		t.Fatalf("%s", got)
	}
	if err := WithText(document, testWordText); err != nil || document.IsChanged() {
		t.Errorf("the same text changed the file: %v", err)
	}
	for _, one := range []struct{ old, new, wanted string }{
		{"Some **bold**", "Some *very* **bold**", `<w:rPr><w:b/><w:color w:val="FF0000"/></w:rPr><w:t>bold</w:t>`},
		{"2. second\n", "2. second\n3. third\n  - a [place](https://example.com/b)\n## More\nIt is https://example.com/c?a=1.\n", `w:id="2" w:author="Somebody"`},
		{"|  | 5 |\n", "| Rent | 5 |\n| Food | **7** |\n", `<w:tblHeader/>`},
		{"| Name | Sum<br>in EUR |\n|---|---|\n|  | 5 |\n", "| Name | When | Sum<br>in EUR |\n|---|---|---|\n|  | now | 5 |\n", ""},
		{"![A cat](word/media/image1.png)\n", "", ""},
		{"1. first\n  1. deeper\n", "- first\n- deeper\n---\n", ""},
		{"last\n", "| a | b | c |\n|---|---|---|\n| d | e | f |\n| g |  | i |\n", ""},
	} {
		document := openDocument(t, content)
		wanted := strings.Replace(testWordText, one.old, one.new, 1)
		if wanted == testWordText {
			t.Fatalf("%q isn't in the text", one.old)
		}
		if err := WithText(document, wanted); err != nil {
			t.Errorf("%q: %v", one.new, err)
			continue
		}
		again := openDocument(t, contentOf(t, document))
		if strings.HasPrefix(one.new, "- first") {
			// the item behind them is the list's first now
			wanted = strings.Replace(wanted, "2. second", "1. second", 1)
		}
		if got := textOfFile(t, again); got != wanted {
			t.Errorf("%q gave\n%s", one.new, got)
		}
		if !strings.Contains(bodyOf(t, document), one.wanted) {
			t.Errorf("%q lost %s", one.new, one.wanted)
		}
	}
	for _, one := range []struct {
		old, new string
		line     int
	}{{"last", "last\n![A dog](word/media/dog.png)", 14}, {"A plan 1", "A plan 2", 11}, {"on Monday", "on Tuesday", 9}} {
		err := WithText(openDocument(t, content), strings.Replace(testWordText, one.old, one.new, 1))
		if held, isText := err.(*TextError); !isText || held.Line != one.line {
			t.Errorf("%q: %v", one.new, err)
		}
	}
}

func TestTextOfDocumentRandom(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(17, 1593))
	content := testDocument(t, testBody)
	made, all := 0, 0
	for range 80 {
		// a text that a person could have made, by random changes of another copy
		other := openDocument(t, content)
		for range 6 {
			other.Do(randomWordStep(random, other.Rows()))
		}
		wanted := textOfFile(t, other)
		document := openDocument(t, content)
		all += 1
		if err := WithText(document, wanted); err != nil {
			if RefusedId(err) == "" {
				t.Fatalf("%v", err)
			}
			if all-made < 12 {
				t.Logf("%v after %s", err, other.Steps())
			}
			continue
		}
		made += 1
		if len(document.Rows()) > 0 && textOfFile(t, document) != wanted {
			t.Fatalf("%s should be %s", textOfFile(t, document), wanted)
		}
		if document.IsChanged() {
			checkDocument(t, document)
		}
	}
	if made*100 < all*70 {
		t.Errorf("too many texts are refused: %d of %d", made, all)
	}
}

func TestTextOfForm(t *testing.T) {
	document := openTestPdf(t, testPdf(testPdfObjects, ""))
	wanted := `name (Your name): old
agree: [ ]
size {Small | Large}: 
land {Germany | Austria}: Germany
remarks: 
`
	if got := textOfFile(t, document); got != wanted {
		t.Fatalf("%s", got)
	}
	changed := strings.NewReplacer("old", "Ann", "[ ]", "[x]", "Large}: ", "Large}: Small", ": Germany", ": Austria", "remarks: ", `remarks: one\ntwo`).Replace(wanted)
	if err := WithText(document, changed); err != nil {
		t.Fatal(err)
	}
	if got := textOfFile(t, openTestPdf(t, contentOf(t, document))); got != changed {
		t.Errorf("%s", got)
	}
	for _, one := range [][2]string{{"name (", "nom ("}, {"[ ]", "yes"}, {"old", "猫"}, {"old", "more than twenty letters"}} {
		if err := WithText(openTestPdf(t, testPdf(testPdfObjects, "")), strings.Replace(wanted, one[0], one[1], 1)); err == nil {
			t.Errorf("%q was made", one[1])
		}
	}
}

func TestMergeDocuments(t *testing.T) {
	content := testDocument(t, testBody)
	changed := func(old string, new string) *WordDocument {
		t.Helper()
		document := openDocument(t, content)
		if err := WithText(document, strings.Replace(testWordText, old, new, 1)); err != nil {
			t.Fatal(err)
		}
		return document
	}
	mine := changed("1. first\n", "1. first thing\n2. another\n")
	theirs := changed("last\n", "last words\nand more\n")
	merged, ok := Merge("a.docx", content, mine.Steps(), contentOf(t, theirs), DefaultLimits())
	if !ok {
		t.Fatal("not merged")
	}
	wanted := strings.NewReplacer("1. first\n", "1. first thing\n2. another\n", "2. second", "3. second", "last\n", "last words\nand more\n").Replace(testWordText)
	if got := textOfFile(t, openDocument(t, merged)); got != wanted {
		t.Errorf("%s", got)
	}
	if _, ok := Merge("a.docx", content, changed("last\n", "at last\n").Steps(), contentOf(t, theirs), DefaultLimits()); ok {
		t.Errorf("two changes of one row were merged")
	}
	if merged, ok := Merge("a.docx", content, theirs.Steps(), contentOf(t, theirs), DefaultLimits()); !ok || !bytes.Equal(merged, contentOf(t, theirs)) {
		t.Errorf("the same change twice isn't the change")
	}
	// two rows right under each other, one changed here and one there
	deeper := changed("  1. deeper\n", "  1. deeper still\n")
	merged, ok = Merge("a.docx", content, changed("1. first\n", "1. first thing\n").Steps(), contentOf(t, deeper), DefaultLimits())
	if !ok {
		t.Fatal("two rows next to each other were not merged")
	}
	wanted = strings.NewReplacer("1. first\n", "1. first thing\n", "  1. deeper\n", "  1. deeper still\n").Replace(testWordText)
	if got := textOfFile(t, openDocument(t, merged)); got != wanted {
		t.Errorf("%s", got)
	}
	// both changed the second of them, or one more came between them
	for _, one := range []string{"1. first thing\n  1. deeper down\n", "1. first thing\n2. another\n  1. deeper\n"} {
		if _, ok := Merge("a.docx", content, changed("1. first\n  1. deeper\n", one).Steps(), contentOf(t, deeper), DefaultLimits()); ok {
			t.Errorf("%q was merged with a change of the row under it", one)
		}
	}
}

func TestMergeForms(t *testing.T) {
	content := testPdf(testPdfObjects, "")
	filled := func(name string, text string) *PdfDocument {
		document := openTestPdf(t, content)
		must(t, document, &Step{Op: OpField, Name: name, Text: text})
		return document
	}
	mine := filled("name", "Ann")
	must(t, mine, &Step{Op: OpNote, Points: []int{100, 100}, Text: "hello"})
	merged, ok := Merge("a.pdf", content, mine.Steps(), contentOf(t, filled("agree", "Yes")), DefaultLimits())
	if !ok {
		t.Fatal("not merged")
	}
	document := openTestPdf(t, merged)
	if document.names["name"].value != "Ann" || document.names["agree"].value != "Yes" || len(document.pages[0].annotations) != 7 {
		t.Errorf("%s", showFields(document))
	}
	if _, ok := Merge("a.pdf", content, mine.Steps(), contentOf(t, filled("name", "Bob")), DefaultLimits()); ok {
		t.Errorf("two names were merged")
	}
}

func TestTextOfWorkbook(t *testing.T) {
	content := testWorkbook(t)
	book := openBook(t, content)
	text := textOfFile(t, book)
	for _, one := range []string{"# Budget\n\tA\tB", "# My notes\n", "1\tKind\tSum\t\t=Budget!B6+Total → 2500\t=D1/10 → 250\n"} {
		if !strings.Contains(text, one) {
			t.Errorf("%q isn't in\n%s", one, text)
		}
	}
	changed := strings.NewReplacer("3\t2\t5\n", "3\t2\t6\n4\ta\\tb\t=B3*2\n").Replace(text) + "# New one\n1\t=1+1 → 5\n"
	if err := WithText(book, changed); err != nil {
		t.Fatal(err)
	}
	got := textOfFile(t, openBook(t, contentOf(t, book)))
	if wanted := strings.Replace(strings.Replace(changed, "=B3*2\n", "=B3*2 → 12\n", 1), "→ 5\n", "→ 2\n", 1); strings.Replace(got, "# New one\n\tA\n", "# New one\n", 1) != wanted {
		one, two := strings.Split(got, "\n"), strings.Split(wanted, "\n")
		for i := range min(len(one), len(two)) {
			if one[i] != two[i] {
				t.Errorf("line %d is %q, should be %q", i+1, one[i], two[i])
			}
		}
	}
	for _, one := range []string{strings.Replace(text, "# Budget", "# Costs", 1), text + "# Budget\n", text + "x\ty\n", text + "3\t9\n"} {
		if _, isText := WithText(openBook(t, content), one).(*TextError); !isText {
			t.Errorf("made %.40q", one[max(len(one)-40, 0):])
		}
	}
}

func TestMergeWorkbooks(t *testing.T) {
	content := testWorkbook(t)
	steps := func(steps ...*Step) *Workbook {
		book := openBook(t, content)
		for _, step := range steps {
			must(t, book, step)
		}
		return book
	}
	notes := openBook(t, content).Sheets()[1].Id
	mine := steps(&Step{Op: OpCell, Sheet: notes, Row: 2, Column: 1, Text: "6"}, &Step{Op: OpCells, Sheet: notes, Row: 5, Column: 0, Text: "a\tb"})
	theirs := steps(&Step{Op: OpCell, Sheet: notes, Row: 2, Column: 0, Text: "7"})
	merged, ok := Merge("a.xlsx", content, mine.Steps(), contentOf(t, theirs), DefaultLimits())
	if !ok {
		t.Fatal("not merged")
	}
	if text := textOfFile(t, openBook(t, merged)); !strings.Contains(text, "3\t7\t6\n") || !strings.Contains(text, "6\ta\tb\n") {
		t.Errorf("%s", text)
	}
	for name, other := range map[string]*Workbook{
		"the same cell":   steps(&Step{Op: OpCell, Sheet: notes, Row: 2, Column: 1, Text: "8"}),
		"a row before":    steps(&Step{Op: OpRows, Sheet: notes, Row: 1, Rows: 1, On: true}),
		"another name":    steps(&Step{Op: OpRenameSheet, Sheet: notes, Text: "Other"}),
		"a column before": steps(&Step{Op: OpColumns, Sheet: notes, Column: 3, Columns: 1, On: true}, &Step{Op: OpCell, Sheet: notes, Row: 0, Column: 3, Text: "x"}),
	} {
		if _, ok := Merge("a.xlsx", content, mine.Steps(), contentOf(t, other), DefaultLimits()); ok {
			t.Errorf("%s: merged", name)
		}
	}
	if _, ok := Merge("a.xlsx", content, steps(&Step{Op: OpRows, Sheet: notes, Row: 1, Rows: 1, On: true}).Steps(), contentOf(t, theirs), DefaultLimits()); ok {
		t.Errorf("a new row was merged")
	}
}
