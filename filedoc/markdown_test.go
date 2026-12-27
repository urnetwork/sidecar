package filedoc

import (
	"fmt"
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// A page beside the text that an editor holds, as the screen has them.
type markdownTyping struct {
	t    testing.TB
	page *Markdown
	text string
}

func openMarkdown(t testing.TB, text string) *markdownTyping {
	page, err := NewMarkdown(text, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return &markdownTyping{t: t, page: page, text: text}
}

// Makes a step and holds what every step promises: the edit makes the page's text of the editor's, and the text read anew
// gives the same page.
func (self *markdownTyping) do(step *Step) error {
	self.t.Helper()
	before := self.text
	edit, err := self.page.Do(step)
	if err != nil {
		if RefusedId(err) == "" {
			self.t.Fatalf("%+v: %v", step, err)
		}
		if self.page.reading.text != before {
			self.t.Fatalf("a refused %+v changed the text\n%q\n%q", step, before, self.page.reading.text)
		}
		return err
	}
	if edit != nil {
		if edit.Start < 0 || edit.End < edit.Start || edit.End > len(self.text) {
			self.t.Fatalf("%+v: an edit outside of the text: %+v", step, edit)
		}
		self.text = self.text[:edit.Start] + edit.Text + self.text[edit.End:]
	}
	if self.page.reading.text != self.text || !utf8.ValidString(self.text) {
		self.t.Fatalf("%+v of %q: the page has %q and the editor %q", step, before, self.page.reading.text, self.text)
	}
	fresh, err := NewMarkdown(self.text, DefaultLimits())
	if err != nil {
		self.t.Fatal(err)
	}
	if one, two := showRows(fresh.Rows()), showRows(self.rows()); one != two && len(fresh.reading.blocks) > 0 {
		self.t.Fatalf("%+v of %q gave %q\nread anew\n%s\non the page\n%s", step, before, self.text, one, two)
	}
	return nil
}

// The rows that the text has.
func (self *markdownTyping) rows() []*PageRow {
	rows := []*PageRow{}
	for _, row := range self.page.Rows() {
		if edges := self.page.edges; edges != nil && edges.place.id == row.Id {
			block, _ := self.page.block(row.Id)
			row = block.row
		}
		rows = append(rows, row)
	}
	return slices.DeleteFunc(rows, func(row *PageRow) bool { return self.page.pending != nil && row.Id == self.page.pending.id })
}

func (self *markdownTyping) must(step *Step) {
	self.t.Helper()
	if err := self.do(step); err != nil {
		self.t.Fatalf("%+v of %q was refused: %v", step, self.text, err)
	}
}

func (self *markdownTyping) row(at int) *PageRow { return self.page.Rows()[at] }

func (self *markdownTyping) type_(text string) {
	self.t.Helper()
	for _, letter := range text {
		id, at := self.page.Focus()
		self.must(&Step{Op: OpText, Id: id, Start: at, End: at, Text: string(letter)})
	}
}

func showMarks(marks []Mark) string {
	parts := []string{}
	for _, one := range normalMarks(marks) {
		parts = append(parts, fmt.Sprintf("%s%d-%d%s", one.Kind, one.Start, one.End, one.Target))
	}
	return strings.Join(parts, ",")
}

func showRows(rows []*PageRow) string {
	lines := []string{}
	for _, row := range rows {
		line := fmt.Sprintf("%s%d i%d q%d %s %v %q %s", row.Kind, row.Level, row.Indent, row.Quote, row.Label, row.IsChecked, row.Text, showMarks(row.Marks))
		for _, cells := range row.Cells {
			for _, cell := range cells {
				line += fmt.Sprintf(" [%q %s]", cell.Text, showMarks(cell.Marks))
			}
			line += " /"
		}
		lines = append(lines, line+row.Language+row.Target)
	}
	return strings.Join(lines, "\n")
}

const markdownSample = `---
title: A plan
---
# Shopping *list*

Some **bold words**, a [link](https://example.com/a "x") and ` + "`code`" + `.
The same paragraph goes on
here.

- [ ] milk
- [x] bread
  - rye
  - [ ] wheat

    a paragraph in it
* other list

3. three
4. four
   1. deeper

> a quote
> goes on
>
> - with an item

| Name | Amount |
|:-----|-------:|
| Ink  | 3      |
| Pens \| more | **4** |

` + "```go\nfunc main() {}\n\n```" + `

    set in code

<div>
html
</div>

Title
=====

![A cat](cat.png)

* * *

[ref]: https://example.com/ref
See [this][ref] and https://example.com/bare too.
`

func TestMarkdownRows(t *testing.T) {
	page := openMarkdown(t, markdownSample)
	expected := `source0 i0 q0  false "---\ntitle: A plan\n---" 
heading1 i0 q0  false "Shopping list" italic9-13
text0 i0 q0  false "Some bold words, a link and code. The same paragraph goes on here." bold5-15,link19-23https://example.com/a,code28-32
check0 i0 q0  false "milk" 
check0 i0 q0  true "bread" 
bullet0 i1 q0  false "rye" 
check0 i1 q0  false "wheat" 
text0 i2 q0  false "a paragraph in it" 
bullet0 i0 q0  false "other list" 
number0 i0 q0 3. false "three" 
number0 i0 q0 4. false "four" 
number0 i1 q0 1. false "deeper" 
text0 i0 q1  false "a quote goes on" 
bullet0 i0 q1  false "with an item" 
table0 i0 q0  false ""  ["Name" ] ["Amount" ] / ["Ink" ] ["3" ] / ["Pens | more" ] ["4" bold0-1] /
code0 i0 q0  false "func main() {}\n" go
code0 i0 q0  false "set in code" 
source0 i0 q0  false "<div>\nhtml\n</div>" 
heading1 i0 q0  false "Title" 
picture0 i0 q0  false "" cat.png
line0 i0 q0  false "" 
source0 i0 q0  false "[ref]: https://example.com/ref" 
text0 i0 q0  false "See this and https://example.com/bare too." link4-8https://example.com/ref,link13-37https://example.com/bare`
	if got := showRows(page.page.Rows()); got != expected {
		one, two := strings.Split(got, "\n"), strings.Split(expected, "\n")
		for i := range min(len(one), len(two)) {
			if one[i] != two[i] {
				t.Errorf("row %d\n%s\nshould be\n%s", i, one[i], two[i])
			}
		}
		t.Fatalf("%d rows, should be %d", len(one), len(two))
	}
}

// A change touches the bytes of the thing changed, and no other.
func TestMarkdownKeepsTheRest(t *testing.T) {
	page := openMarkdown(t, markdownSample)
	page.must(&Step{Op: OpText, Id: page.row(4).Id, Start: 5, End: 5, Text: "s"})
	page.must(&Step{Op: OpCheck, Id: page.row(3).Id, On: true})
	page.must(&Step{Op: OpText, Id: page.row(14).Id, Cell: true, Row: 1, Column: 1, Start: 0, End: 1, Text: "12"})
	page.must(&Step{Op: OpText, Id: page.row(2).Id, Start: 5, End: 9, Text: "strong"})
	page.must(&Step{Op: OpText, Id: page.row(18).Id, Start: 5, End: 5, Text: "s"})
	wanted := strings.NewReplacer("- [x] bread", "- [x] breads", "- [ ] milk", "- [x] milk", "| Ink  | 3      |", "| Ink  | 12      |", "**bold words**", "**strong words**", "Title\n", "Titles\n").Replace(markdownSample)
	if page.text != wanted {
		t.Fatalf("got\n%s", page.text)
	}
}

func TestMarkdownWriting(t *testing.T) {
	page := openMarkdown(t, "")
	page.must(&Step{Op: OpKind, Id: page.row(0).Id, Kind: RowHeading, Level: 2})
	page.type_("Plan\nFirst *this*, then 2 < 3 & [so]\n")
	id, _ := page.page.Focus()
	page.must(&Step{Op: OpKind, Id: id, Kind: RowCheck})
	page.type_("milk\nbread\n\nafter\n")
	if page.text != "## Plan\n\nFirst *this\\*, then 2 < 3 & [so]\n\n- [ ] milk\n- [ ] bread\n\nafter\n" {
		t.Fatalf("%q", page.text)
	}
	id, at := page.page.Focus()
	page.must(&Step{Op: OpStyle, Id: id, Start: at, End: at, Kind: MarkBold, On: true})
	page.type_("so be it")
	if !strings.HasSuffix(page.text, "after\n\n**so be it**\n") {
		t.Fatalf("%q", page.text)
	}
}

func TestMarkdownChanges(t *testing.T) {
	for _, one := range []struct {
		name, text, wanted string
		step               func(page *markdownTyping) *Step
	}{
		{"bold", "one two three\n", "one **two** three\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpStyle, Id: page.row(0).Id, Start: 4, End: 7, Kind: MarkBold, On: true}
		}},
		{"not bold", "one **two** three\n", "one two three\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpStyle, Id: page.row(0).Id, Start: 4, End: 7, Kind: MarkBold}
		}},
		{"a link", "see here now\n", "see [here](https://example.com/x) now\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpLink, Id: page.row(0).Id, Start: 4, End: 8, Text: "https://example.com/x"}
		}},
		{"split", "one two\nthree\n", "one\n\ntwo\nthree\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpText, Id: page.row(0).Id, Start: 3, End: 3, Text: "\n"}
		}},
		{"split an item", "1. one two\n2. three\n", "1. one\n2. two\n2. three\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpText, Id: page.row(0).Id, Start: 3, End: 3, Text: "\n"}
		}},
		{"join", "one\n\ntwo\n", "onetwo\n", func(page *markdownTyping) *Step { return &Step{Op: OpJoin, Id: page.row(1).Id} }},
		{"deeper", "- one\n- two\n  - three\n", "- one\n  - two\n    - three\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpIndent, Id: page.row(1).Id, On: true}
		}},
		{"less deep", "- one\n  - two\n    - three\n", "- one\n- two\n  - three\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpIndent, Id: page.row(1).Id}
		}},
		{"out", "- one\n- two\n- three\n", "- one\n- three\n", func(page *markdownTyping) *Step { return &Step{Op: OpRemoveRow, Id: page.row(1).Id} }},
		{"a table's row", "| a | b |\n|---|--:|\n| 1 | 2 |\n", "| a | b |\n| --- | --: |\n| 1 | 2 |\n|  |  |\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpTableRow, Id: page.row(0).Id, Row: 2, On: true}
		}},
		{"a table's column", "| a | b |\n|---|--:|\n| 1 | 2 |\n", "| b |\n| --: |\n| 2 |\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpTableColumn, Id: page.row(0).Id, Column: 0}
		}},
		{"a new table", "one\n", "one\n\n|  |  |\n| --- | --- |\n|  |  |\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpAddRow, Id: page.row(0).Id, Kind: RowTable}
		}},
		{"a pipe in a cell", "| a |\n|---|\n| 1 |\n", "| a |\n|---|\n| 1\\|2 |\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpText, Id: page.row(0).Id, Cell: true, Row: 1, Start: 1, End: 1, Text: "|2"}
		}},
		{"what looks like a heading", "one\n", "\\# one\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpText, Id: page.row(0).Id, Text: "# "}
		}},
		{"code", "a\n\nx = 1\n", "a\n\n```\nx = 1\n```\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpKind, Id: page.row(1).Id, Kind: RowCode}
		}},
		{"pasted lines", "- one\n", "- one a\n- b\n- c\n", func(page *markdownTyping) *Step {
			return &Step{Op: OpText, Id: page.row(0).Id, Start: 3, End: 3, Text: " a\nb\nc"}
		}},
	} {
		page := openMarkdown(t, one.text)
		page.must(one.step(page))
		if page.text != one.wanted {
			t.Errorf("%s: %q, should be %q", one.name, page.text, one.wanted)
		}
	}
}

// Any change of any text keeps what do holds, and most changes are made.
func TestMarkdownRandomChanges(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(7, 1593))
	texts := []string{"a", " ", "*", "_", "`", "[", "]", "(x)", "#", "- ", "1. ", ">", "|", "<b>", "&amp;", "\\", "é", "😀", "\n", "~~", "http://a.b", "\u2028", "word", "!", ":"}
	kinds := []string{RowText, RowHeading, RowBullet, RowNumber, RowCheck, RowCode}
	styles := []string{MarkBold, MarkItalic, MarkStrike, MarkCode, MarkLink}
	made, all := map[string]int{}, map[string]int{}
	rounds := 60
	if testing.Short() {
		rounds = 25
	}
	for range rounds {
		page := openMarkdown(t, markdownSample)
		for range 40 {
			rows := page.page.Rows()
			row := rows[random.IntN(len(rows))]
			step := &Step{Op: []string{OpText, OpText, OpText, OpText, OpStyle, OpLink, OpKind, OpIndent, OpCheck, OpJoin, OpAddRow, OpRemoveRow, OpTableRow, OpTableColumn}[random.IntN(14)], Id: row.Id, On: random.IntN(2) == 0}
			text := row.Text
			if len(row.Cells) > 0 {
				step.Cell, step.Row, step.Column = true, random.IntN(len(row.Cells)), random.IntN(len(row.Cells[0]))
				text = row.Cells[step.Row][step.Column].Text
			}
			step.Start = random.IntN(len(text) + 1)
			step.End = min(len(text), step.Start+random.IntN(4))
			if !(styled{text: text}).fits(step.Start, step.End) {
				continue
			}
			switch step.Op {
			case OpText:
				step.Text = texts[random.IntN(len(texts))]
			case OpStyle:
				step.Kind = styles[random.IntN(4)]
			case OpLink:
				step.Text = "https://example.com/" + formatInt(random.IntN(9))
			case OpKind, OpAddRow:
				step.Kind, step.Level = kinds[random.IntN(len(kinds))], 1+random.IntN(6)
			}
			all[step.Op] += 1
			before := page.text
			if page.do(step) == nil {
				made[step.Op] += 1
			} else if step.Op == OpText && row.CanEdit {
				lines := strings.Split(row.Text, "\n")
				t.Logf("refused %q at %d-%d of %s %q %s in %q", step.Text, step.Start, step.End, row.Kind, lines[0], showMarks(row.Marks), before[max(0, strings.Index(before, lines[0])-60):min(len(before), strings.Index(before, lines[0])+90)])
			}
		}
	}
	t.Logf("made %v of %v", made, all)
	if made[OpText]*100 < all[OpText]*85 || made[OpStyle]*100 < all[OpStyle]*50 {
		t.Fatalf("too many changes are refused: %v of %v", made, all)
	}
}

func TestMarkdownEmptyBoxes(t *testing.T) {
	for _, one := range [][3]string{{"- [ ]\n", "`", "- [ ] \\`\n"}, {"- [ ] \n- [ ] b\n", "a", "- [ ] a\n- [ ] b\n"}, {"-\n", "a", "- a\n"}, {"#\n", "a", "# a\n"}, {"> \n", "a", "> a\n"}} {
		page := openMarkdown(t, one[0])
		if err := page.do(&Step{Op: OpText, Id: page.row(0).Id, Text: one[1]}); err != nil || page.text != one[2] {
			t.Errorf("%q: %q %v", one[0], page.text, err)
		}
	}
}

// Ends a fuzzing run that hangs, with what it hangs on. The go tool waits for ever.
func endless(inputs ...any) func() {
	timer := time.AfterFunc(5*time.Second, func() { panic(fmt.Sprintf("it takes too long: %q", inputs)) })
	return func() { timer.Stop() }
}

func FuzzMarkdown(f *testing.F) {
	f.Add(markdownSample, "*x*", uint16(3), uint16(4))
	f.Add("- [ ] \n- \n1. - > a\n", "\n", uint16(1), uint16(0))
	f.Fuzz(func(t *testing.T, text string, typed string, at uint16, from uint16) {
		if !utf8.ValidString(text) || len(text) > 4096 || len(typed) > 64 {
			return
		}
		defer endless(text, typed)()
		page, err := NewMarkdown(text, DefaultLimits())
		if err != nil {
			return
		}
		typing := &markdownTyping{t: t, page: page, text: text}
		rows := page.Rows()
		row := rows[int(at)%len(rows)]
		start := int(from) % (len(row.Text) + 1)
		_ = typing.do(&Step{Op: OpText, Id: row.Id, Start: start, End: start, Text: typed})
		if row, _ := rowOf(page.Rows(), row.Id); row != nil {
			_ = typing.do(&Step{Op: OpStyle, Id: row.Id, End: len(row.Text), Kind: MarkBold, On: true})
			_ = typing.do(&Step{Op: OpJoin, Id: row.Id})
		}
	})
}

// Texts that are made to take for ever: many signs that begin something and never end it.
func TestMarkdownHostileTexts(t *testing.T) {
	const size = 100000
	for _, one := range []string{"*", "_a", "[", "[a](", "`", "`a``", "> ", "- ", "<", "<a ", "![", "|a", "~~a", "&", "\\", "[a]: b\n", "* a\n", "a\n", "***a", "[[a]](", "1. ", "<!--", "\t", "#", "http://"} {
		text := strings.Repeat(one, size/len(one))
		start := time.Now()
		page, err := NewMarkdown(text, DefaultLimits())
		if err == nil && len(page.Rows()) > 0 {
			row := page.Rows()[0]
			_, _ = page.Do(&Step{Op: OpText, Id: row.Id, Text: "x"})
		}
		took := time.Since(start)
		// a machine with much else to do takes seconds for what grows as the text does; what grows faster takes far longer
		if took > 5*time.Second {
			t.Errorf("%q takes %s", one, took)
		}
	}
}

func BenchmarkMarkdownLetter(b *testing.B) {
	page, err := NewMarkdown(strings.Repeat(markdownSample, 1000), DefaultLimits())
	if err != nil {
		b.Fatal(err)
	}
	id := page.Rows()[2].Id
	b.ReportMetric(float64(len(page.reading.text)), "text-bytes")
	b.ResetTimer()
	for b.Loop() {
		if _, err := page.Do(&Step{Op: OpText, Id: id, Text: "a"}); err != nil {
			b.Fatal(err)
		}
	}
}
