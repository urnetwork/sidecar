package filedoc

import (
	mathrand "math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// The texts that rows should have after a change of a selection, for a page whose rows are all text.
func replacedRows(rows []*PageRow, step *Step) []string {
	held, _ := selectedRows(rows, step)
	texts := []string{}
	for _, row := range rows[:held.firstAt] {
		texts = append(texts, row.Text)
	}
	texts = append(texts, strings.Split(held.first.Text[:held.from]+step.Text+held.last.Text[held.to:], "\n")...)
	for _, row := range rows[held.lastAt+1:] {
		texts = append(texts, row.Text)
	}
	return texts
}

// The rows' texts without the spaces at their edges, which not every file holds, and without empty rows.
func rowTexts(texts []string) string {
	kept := []string{}
	for _, one := range texts {
		if one = strings.TrimSpace(one); one != "" {
			kept = append(kept, one)
		}
	}
	return strings.Join(kept, "|")
}

func textsOf(rows []*PageRow) []string {
	texts := []string{}
	for _, row := range rows {
		texts = append(texts, row.Text)
	}
	return texts
}

func TestMarkdownRowsReplaced(t *testing.T) {
	const text = "# One two\n\nthree **four** five\n\n- six\n  - seven eight\n\nnine\n"
	for _, one := range []struct {
		from, start, to, end int
		text, wanted         string
		at                   int
	}{
		{0, 4, 1, 6, "", "# One **four** five\n\n- six\n  - seven eight\n\nnine\n", 4},
		{1, 6, 0, 4, "x", "# One x**four** five\n\n- six\n  - seven eight\n\nnine\n", 5},
		{1, 5, 3, 5, "", "# One two\n\nthree eight\n\nnine\n", 5},
		{0, 0, 4, 4, "", "# \n", 0},
		{0, 0, 1, 11, "", "# five\n\n- six\n  - seven eight\n\nnine\n", 0},
		{2, 1, 4, 2, "a\nb", "# One two\n\nthree **four** five\n\n- sa\n- bne\n", 1},
		{0, 1, 0, 3, "h", "# Oh two\n\nthree **four** five\n\n- six\n  - seven eight\n\nnine\n", 2},
	} {
		page := openMarkdown(t, text)
		rows := page.page.Rows()
		page.must(&Step{Op: OpReplace, Id: rows[one.from].Id, Start: one.start, To: rows[one.to].Id, End: one.end, Text: one.text})
		if page.text != one.wanted {
			t.Errorf("%+v gave %q", one, page.text)
		}
		if id, at := page.page.Focus(); at != one.at {
			t.Errorf("%+v: focus at %d of %d", one, at, id)
		}
	}
	// rows that aren't text go whole, and what isn't there refuses
	page := openMarkdown(t, "a b\n\n| x |\n|---|\n| y |\n\n---\n\nc d\n")
	rows := page.page.Rows()
	if got := CopyRows(rows, &Step{Id: rows[0].Id, Start: 2, To: rows[3].Id, End: 1}); got != "b\nx\ny\n\nc" {
		t.Errorf("%q", got)
	}
	page.must(&Step{Op: OpReplace, Id: rows[1].Id, Start: 0, To: rows[2].Id, End: 1, Text: "new"})
	if page.text != "a b\n\nnew\n\nc d\n" {
		t.Errorf("%q", page.text)
	}
	if err := page.do(&Step{Op: OpReplace, Id: rows[1].Id, To: rows[3].Id}); RefusedId(err) == "" {
		t.Errorf("%v", err)
	}
}

func TestMarkdownRandomRowsReplaced(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(11, 1593))
	made, all := 0, 0
	// a link that needs a row of the selection keeps it (TestMarkdownRowsReplaced)
	sample := strings.Replace(markdownSample, "[this][ref]", "[this](https://example.com/ref)", 1)
	if sample == markdownSample {
		t.Fatal("the sample has no such link")
	}
	for range 600 {
		page := openMarkdown(t, sample)
		for range 3 {
			rows := page.page.Rows()
			if len(rows) == 0 {
				break
			}
			first := random.IntN(len(rows))
			last := min(len(rows)-1, first+random.IntN(4))
			place := func(row *PageRow) int {
				if !row.isWritten() {
					return random.IntN(2)
				}
				at := random.IntN(len(row.Text) + 1)
				for !row.styled().fits(at, at) {
					at -= 1
				}
				return at
			}
			step := &Step{Op: OpReplace, Id: rows[first].Id, Start: place(rows[first]), To: rows[last].Id, End: place(rows[last]), Text: []string{"", "", "x", "two words", "a\nb"}[random.IntN(5)]}
			if first == last && step.End < step.Start {
				step.Start, step.End = step.End, step.Start
			}
			if first == last && !rows[first].isWritten() && (step.Start == step.End || step.Start > 0) {
				continue
			}
			before := page.text
			all += 1
			isPlain := !slices.ContainsFunc(rows[first:last+1], func(row *PageRow) bool { return !row.isWritten() || strings.Contains(row.Text, "\n") })
			if page.do(step) != nil {
				if all-made < 12 {
					t.Logf("refused %d-%d %q from %s %.20q to %s %.20q", step.Start, step.End, step.Text, rows[first].Kind, rows[first].Text, rows[last].Kind, rows[last].Text)
				}
				continue
			}
			made += 1
			if !isPlain {
				continue
			}
			if got, wanted := rowTexts(textsOf(page.page.Rows())), rowTexts(replacedRows(rows, step)); got != wanted {
				t.Fatalf("%+v of %q gave %q: %s, should be %s", step, before, page.text, got, wanted)
			}
		}
	}
	t.Logf("made %d of %d", made, all)
	if made*100 < all*85 {
		t.Fatalf("too many are refused: %d of %d", made, all)
	}
}
