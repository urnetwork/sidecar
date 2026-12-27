package filedoc

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// The objects of a small form, by number from 1 on.
var testPdfObjects = []string{
	`<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[5 0 R 6 0 R 7 0 R 10 0 R 11 0 R]/DA(/F1 0 Tf 0 0 1 rg)>>>>`,
	`<</Type/Pages/Count 2/Kids[3 0 R 4 0 R]/MediaBox[0 0 200 400]/Resources<<>>>>`,
	`<</Type/Page/Parent 2 0 R/Contents 12 0 R/Annots[5 0 R 6 0 R 8 0 R 9 0 R 10 0 R 11 0 R]>>`,
	`<</Type/Page/Parent 2 0 R/Rotate 90/CropBox[10 20 110 320]/Contents[12 0 R]>>`,
	`<</Type/Annot/Subtype/Widget/FT/Tx/T(name)/TU(Your name)/Rect[20 300 120 320]/MaxLen 20/V(old)/F 4>>`,
	`<</Type/Annot/Subtype/Widget/FT/Btn/T<FEFF00610067007200650065>/Rect[20 280 30 290]/AP<</N<</Yes 12 0 R/Off 12 0 R>>>>/AS/Off/V/Off>>`,
	`<</FT/Btn/Ff 49152/T(size)/Kids[8 0 R 9 0 R]>>`,
	`<</Type/Annot/Subtype/Widget/Parent 7 0 R/Rect[20 260 30 270]/AP<</N<</Small 12 0 R/Off 12 0 R>>>>/AS/Off>>`,
	`<</Type/Annot/Subtype/Widget/Parent 7 0 R/Rect[40 260 50 270]/AP<</N<</Large 12 0 R/Off 12 0 R>>>>/AS/Off>>`,
	`<</Type/Annot/Subtype/Widget/FT/Ch/Ff 131072/T(land)/Opt[[(de)(Germany)][(at)(Austria)]]/V(de)/Rect[20 230 120 250]>>`,
	`<</Type/Annot/Subtype/Widget/FT/Tx/Ff 4096/T(remarks)/Rect[20 100 180 200]/AA<</F<</S/JavaScript/JS(app.alert\(1\))>>>>>>`,
	"<</Length 29>>\nstream\nq 2 0 0 2 0 0 cm 0 0 9 9 re f\nendstream",
}

func testPdf(objects []string, trailer string) []byte {
	out := bytes.NewBufferString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	places := []int{}
	for i, one := range objects {
		places = append(places, out.Len())
		fmt.Fprintf(out, "%d 0 obj\n%s\nendobj\n", i+1, one)
	}
	start := out.Len()
	fmt.Fprintf(out, "xref\n0 %d\n0000000000 65535 f\r\n", len(objects)+1)
	for _, one := range places {
		fmt.Fprintf(out, "%010d 00000 n\r\n", one)
	}
	fmt.Fprintf(out, "trailer\n<</Size %d/Root 1 0 R%s>>\nstartxref\n%d\n%%%%EOF", len(objects)+1, trailer, start)
	return out.Bytes()
}

// The same objects packed into a stream, with a stream for their table, as newer programs write them.
func testPackedPdf(objects []string) []byte {
	out := bytes.NewBufferString("%PDF-1.7\n")
	last := len(objects)
	head, body := "", ""
	for i, one := range objects[:last-1] {
		head += fmt.Sprintf("%d %d ", i+1, len(body))
		body += one + "\n"
	}
	places := []int{out.Len()}
	fmt.Fprintf(out, "%d 0 obj\n%s\nendobj\n", last, objects[last-1])
	places = append(places, out.Len())
	fmt.Fprintf(out, "%d 0 obj\n%s\nendobj\n", last+1, appendPdf(nil, packedStream(pdfDict{{name: "Type", value: pdfName("ObjStm")}, {name: "N", value: last - 1}, {name: "First", value: len(head)}}, []byte(head+body))))
	start := out.Len()
	table := []byte{0, 0, 0, 0}
	for i := range last - 1 {
		table = append(table, 2, 0, byte(last+1), byte(i))
	}
	for _, one := range append(places, start) {
		table = append(table, 1, byte(one>>8), byte(one), 0)
	}
	// each line as PNG would pack it, by the one above
	lines, before := []byte{}, make([]byte, 4)
	for i := 0; i < len(table); i += 4 {
		lines = append(lines, 2)
		for j := range 4 {
			lines = append(lines, table[i+j]-before[j])
		}
		before = table[i : i+4]
	}
	fmt.Fprintf(out, "%d 0 obj\n%s\nendobj\nstartxref\n%d\n%%%%EOF\n", last+2, appendPdf(nil, packedStream(pdfDict{{name: "Type", value: pdfName("XRef")}, {name: "Size", value: last + 3}, {name: "Root", value: pdfRef{number: 1}}, {name: "W", value: pdfArray{1, 2, 1}},
		{name: "DecodeParms", value: pdfDict{{name: "Predictor", value: 12}, {name: "Columns", value: 4}}}}, lines)), start)
	return out.Bytes()
}

func openTestPdf(t testing.TB, content []byte) *PdfDocument {
	t.Helper()
	file, err := Open("form.pdf", content, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return file.(*PdfDocument)
}

func showFields(document *PdfDocument) string {
	out := []string{}
	for _, one := range document.Fields() {
		out = append(out, fmt.Sprintf("%s %s %q on %q %d %v,%v-%v,%v", one.Name, one.Kind, one.Value, one.OnValue, one.Page, one.Left, one.Top, one.Right, one.Bottom))
	}
	return strings.Join(out, "\n")
}

// What every reader draws for a field: the bytes of its look.
func lookedAt(t testing.TB, document *PdfDocument, name string, place int) string {
	t.Helper()
	widget := document.names[name].places[place]
	stream, isStream := document.objects.resolve(document.objects.dict(widget.dict.get("AP")).get("N")).(*pdfStream)
	if !isStream {
		t.Fatalf("%s has no look", name)
	}
	data, err := document.objects.unpack(stream)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPdfFills(t *testing.T) {
	for name, content := range map[string][]byte{"plain": testPdf(testPdfObjects, ""), "packed": testPackedPdf(testPdfObjects)} {
		document := openTestPdf(t, content)
		wanted := `name text "old" on "" 0 20,80-120,100
agree check "" on "Yes" 0 20,110-30,120
size radio "" on "Small" 0 20,130-30,140
size radio "" on "Large" 0 40,130-50,140
land choice "Germany" on "" 0 20,150-120,170
remarks text "" on "" 0 20,200-180,300`
		if got := showFields(document); got != wanted {
			t.Fatalf("%s: %s", name, got)
		}
		if pages := document.Pages(); len(pages) != 2 || pages[0] != (PdfPage{Width: 200, Height: 400}) || pages[1] != (PdfPage{Width: 300, Height: 100}) {
			t.Errorf("%s: %+v", name, pages)
		}
		if !slices.Equal(document.KeptIds(), []string{KeptScripts}) {
			t.Errorf("%s: kept %v", name, document.KeptIds())
		}
		for field, text := range map[string]string{"name": "Zoë (née O'Hara)", "agree": "Yes", "size": "Large", "land": "Austria", "remarks": "one\ntwo words that are far too long to stand on one line of it"} {
			must(t, document, &Step{Op: OpField, Name: field, Text: text})
		}
		changed := contentOf(t, document)
		// readers that expect each table to begin with object 0 don't take the numbers for wrong ones
		if name == "plain" && !bytes.Contains(changed[len(content):], []byte("xref\n0 1\n0000000000 65535 f\r\n")) {
			t.Errorf("the added table doesn't begin with object 0")
		}
		if !bytes.HasPrefix(changed, content) {
			t.Errorf("%s: the file before isn't kept as it was", name)
		}
		again := openTestPdf(t, changed)
		if showFields(again) != showFields(document) {
			t.Errorf("%s: read again\n%s\nshould be\n%s", name, showFields(again), showFields(document))
		}
		if look := lookedAt(t, again, "name", 0); !strings.Contains(look, "0 0 1 rg /Helv 12 Tf") || !strings.Contains(look, "<5A6FEB20286EE965204F274861726129> Tj") {
			t.Errorf("%s: %s", name, look)
		}
		if look := lookedAt(t, again, "remarks", 0); strings.Count(look, "Tj") != 3 {
			t.Errorf("%s: %s", name, look)
		}
		for i, state := range []string{"Off", "Large"} {
			if got := again.names["size"].places[i].dict.get("AS"); got != pdfName(state) {
				t.Errorf("%s: button %d is %v", name, i, got)
			}
		}
		if again.objects.dict(again.names["land"].dict).get("V") == nil || again.names["land"].value != "at" {
			t.Errorf("%s: the choice is %q", name, again.names["land"].value)
		}
		// a file that was changed is changed once more
		must(t, again, &Step{Op: OpField, Name: "agree", Text: ""})
		if got := openTestPdf(t, contentOf(t, again)).names["agree"].value; got != "Off" {
			t.Errorf("%s: agree is %q", name, got)
		}
		for document.Undo() {
		}
		if !bytes.Equal(contentOf(t, document), content) {
			t.Errorf("%s: taken back isn't the file", name)
		}
	}
	document := openTestPdf(t, testPdf(testPdfObjects, ""))
	for _, one := range []struct{ name, text, id string }{{"name", "more than twenty letters", RefusedValue}, {"name", "a\nb", RefusedValue}, {"land", "France", RefusedValue}, {"size", "Medium", RefusedValue}, {"other", "a", RefusedGone}, {"name", "Łukasz", RefusedLetters}} {
		if got := RefusedId(document.Do(&Step{Op: OpField, Name: one.name, Text: one.text})); got != one.id {
			t.Errorf("%s %q: %q should be %q", one.name, one.text, got, one.id)
		}
	}
}

func TestPdfPaintedLetters(t *testing.T) {
	document := openTestPdf(t, testPdf(testPdfObjects, ""))
	words := document.WordsFor("name", "Łukasz 猫")
	if words == nil || words.Width != 400 || words.Height != 80 || words.IsLong || words.Size != 48 {
		t.Fatalf("%+v", words)
	}
	if document.WordsFor("name", "Lukas") != nil || document.WordsFor("land", "猫") != nil {
		t.Errorf("letters are asked for that aren't needed")
	}
	painted := image.NewNRGBA(image.Rect(0, 0, words.Width, words.Height))
	painted.SetNRGBA(5, 5, color.NRGBA{A: 200})
	must(t, document, &Step{Op: OpField, Name: "name", Text: "Łukasz 猫", Drawn: pngOf(t, painted)})
	again := openTestPdf(t, contentOf(t, document))
	if again.names["name"].value != "Łukasz 猫" || !strings.Contains(lookedAt(t, again, "name", 0), "100 0 0 20 0 0 cm /Words Do") {
		t.Errorf("%q %s", again.names["name"].value, lookedAt(t, again, "name", 0))
	}
}

func TestPdfNotesAndDrawings(t *testing.T) {
	content := testPdf(testPdfObjects, "")
	document := openTestPdf(t, content)
	must(t, document, &Step{Op: OpNote, Page: 1, Points: []int{29900, 1000}, Text: "See (here) 猫"})
	must(t, document, &Step{Op: OpDraw, Page: 1, Points: []int{1000, 2000, 3000, 2000, -1, -1, 5000, 5000}, Color: "#ff0000", Width: 150})
	must(t, document, &Step{Op: OpDraw, Page: 0, Points: []int{1000, 2000, 3000, 2000}, Color: "#000000", Width: 100})
	added := document.Added()
	if len(added) != 3 || !added[0].IsNote || added[1].Left != 9.25 || added[1].Bottom != 50.75 {
		t.Errorf("%+v", added)
	}
	must(t, document, &Step{Op: OpRemove, Id: added[2].Id})
	again := openTestPdf(t, contentOf(t, document))
	page := again.pages[1]
	if again.pages[0].dict.get("Contents") != (pdfRef{number: 12}) {
		t.Errorf("a page without a change was written")
	}
	note := again.objects.dict(page.annotations[0])
	// the page is turned: its sign stands at the right of what is shown, which is the top of the page
	if left, bottom, right, top, _ := again.box(note.get("Rect")); left != 20 || right != 40 || bottom != 300 || top != 320 || readPdfText(note.get("Contents")) != "See (here) 猫" {
		t.Errorf("%s", appendPdf(nil, note))
	}
	contents := page.dict.get("Contents").(pdfArray)
	if len(contents) != 3 || contents[1] != (pdfRef{number: 12}) {
		t.Fatalf("%v", contents)
	}
	data, err := again.objects.unpack(again.objects.resolve(contents[2]).(*pdfStream))
	// the page's own stream leaves a state open, which is closed too
	if wanted := "\nQ Q q 0 1 1 0 10 20 cm 1 J 1 j\n1 0 0 RG 1.5 w\n10 20 m 30 20 l S\n50 50 m 50 50 l S\nQ\n"; err != nil || string(data) != wanted {
		t.Errorf("%q", data)
	}
	if RefusedId(document.Do(&Step{Op: OpNote, Page: 2, Points: []int{0, 0}, Text: "a"})) == "" || RefusedId(document.Do(&Step{Op: OpNote, Points: []int{0, 0}, Text: " "})) == "" {
		t.Errorf("a note without a page or a text was made")
	}
}

func TestPdfReadOnly(t *testing.T) {
	with := func(at int, text string) []byte {
		objects := slices.Clone(testPdfObjects)
		objects[at] = text
		return testPdf(objects, "")
	}
	for id, content := range map[string][]byte{
		ReadOnlyPassword: testPdf(testPdfObjects, "/Encrypt<</Filter/Standard>>"),
		ReadOnlySigned:   with(10, `<</FT/Sig/T(sign)/V<</Type/Sig>>>>`),
		ReadOnlyForm:     with(0, `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[]/XFA(a)>>>>`),
		ReadOnlyDamaged:  with(1, `<</Type/Pages/Kids[2 0 R]>>`),
	} {
		if _, err := Open("a.pdf", content, DefaultLimits()); err == nil || ReadOnlyId(err) != id {
			t.Errorf("%s: %v", id, err)
		}
	}
	// a table that leads back to itself
	loop := testPdf(testPdfObjects, "/Prev 0")
	at := bytes.LastIndex(loop, []byte("xref\n0"))
	loop = bytes.Replace(loop, []byte("/Prev 0"), fmt.Appendf(nil, "/Prev %d", at), 1)
	if _, err := Open("a.pdf", loop, DefaultLimits()); err == nil {
		t.Errorf("a table that leads back to itself was read")
	}
}

func FuzzPdf(f *testing.F) {
	f.Add(testPdf(testPdfObjects, ""), uint64(1))
	f.Add(testPackedPdf(testPdfObjects), uint64(2))
	f.Add(testWidePdf(func(number int, line *[3]int64) {}), uint64(3))
	f.Add(testWidePdf(func(number int, line *[3]int64) { line[2] = -line[2] }), uint64(4))
	f.Fuzz(func(t *testing.T, content []byte, seed uint64) {
		defer endless(string(content), seed)()
		limits := DefaultLimits()
		limits.PartByteCount, limits.TotalByteCount, limits.ObjectCount = 1<<20, 1<<21, 5000
		file, err := OpenPdf(content, limits)
		if err != nil {
			return
		}
		document := file.(*PdfDocument)
		random := mathrand.New(mathrand.NewPCG(seed, 7))
		texts := []string{"", "a", "é (x) \\", "two words\nand a line", strings.Repeat("long ", 40)}
		for _, field := range document.Fields() {
			text := texts[random.IntN(len(texts))]
			if field.OnValue != "" {
				text = field.OnValue
			}
			document.Do(&Step{Op: OpField, Name: field.Name, Text: text})
		}
		document.Do(&Step{Op: OpNote, Page: random.IntN(len(document.pages)), Points: []int{random.IntN(9000), random.IntN(9000)}, Text: "note"})
		document.Do(&Step{Op: OpDraw, Page: random.IntN(len(document.pages)), Points: []int{1, 2, 300, 400, -1, -1, 5, 6}, Color: "#123456", Width: 100})
		changed, err := document.Content()
		if err != nil {
			return
		}
		if !bytes.HasPrefix(changed, content) {
			t.Fatal("the file before isn't kept")
		}
		again, err := OpenPdf(changed, limits)
		if err != nil {
			t.Fatal(err)
		}
		if one, two := showFields(document), showFields(again.(*PdfDocument)); one != two && !strings.Contains(one, "\t") {
			t.Fatalf("read again\n%s\nshould be\n%s", two, one)
		}
	})
}
