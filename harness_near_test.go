//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// What a search over these files says where none of them has the pattern.
func testNearText(search *HarnessScriptSearch, files [][2]string) string {
	text := ""
	near := newHarnessNearSearch(search, DefaultHarnessNearSettings(), testUnchecked, func(search *harnessNearSearch, _ bool) {
		text = search.text(DefaultHarnessNoteSettings(), func(name string, line int) string {
			for _, file := range files {
				if file[0] == name {
					return ToolTableHeaderOf(name, []byte(file[1]), line)
				}
			}
			return ""
		})
	})
	for _, file := range files {
		near.File(file[0])
		if !search.Names {
			for i, line := range strings.Split(file[1], "\n") {
				near.Line(i+1, []byte(line))
			}
		}
	}
	near.End(false)
	return text
}

var testNearFiles = [][2]string{
	{"/evs/shed/list.md", "# Lamps\n- one lamp, blue, for the porch\n- ladder from Orin\n"},
	{"/evs/shed/paint.md", "blue paint\nbrushes from Orin\n"},
	{"/evs/shed/loans.csv", "who,what,days\nOrin,Lampe bleue,12\n"},
	{"/evs/shed/rest.md", "nothing here\n"},
}

// A phrase is answered with the files that hold most of its words, the line that holds most of them, and how many files hold
// each, with the nearest word for one that no file has.
func TestNearAnswersAPhrase(t *testing.T) {
	want := `Nothing holds "blue lamps, twelve days, from Oren". The nearest of 4 files searched:
  /evs/shed/list.md:2  3 of 6 words: blue, lamps, from   "- one lamp, blue, for the porch"
  /evs/shed/paint.md:1  2 of 6 words: blue, from   "blue paint"
  /evs/shed/loans.csv:1  1 of 6 words: days   "who,what,days"
Files that hold each word: blue 2, lamps 1, twelve 0, days 1, from 2, oren 0 (nearest: orin 3)`
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"blue lamps, twelve days, from Oren"}, Fixed: true}, testNearFiles); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// a row of a table comes with the names of its columns
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"orin bleue"}, Fixed: true}, testNearFiles); !strings.Contains(got, `"Orin,Lampe bleue,12" (columns who,what,days)`) {
		t.Error(got)
	}
}

func TestNearAnswersAWord(t *testing.T) {
	got := testNearText(&HarnessScriptSearch{Patterns: []string{"Oren"}}, testNearFiles)
	want := `Nothing holds "Oren". The nearest of 4 files searched:
  orin  in 3 files, as /evs/shed/list.md:3   "- ladder from Orin"`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"zeppelin"}}, testNearFiles); got != `Nothing holds "zeppelin", nor a word like it, in the 4 files searched: /evs/shed/list.md, /evs/shed/paint.md, /evs/shed/loans.csv, /evs/shed/rest.md` {
		t.Error(got)
	}
	// one word with two endings
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"painter"}}, testNearFiles); got != "Nothing holds \"painter\". The nearest of 4 files searched:\n  /evs/shed/paint.md:1   \"blue paint\"" {
		t.Error(got)
	}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"brushing"}}, testNearFiles); got != "Nothing holds \"brushing\". The nearest of 4 files searched:\n  brushes  in 1 file, as /evs/shed/paint.md:2   \"brushes from Orin\"" {
		t.Error(got)
	}
	// a number that is near another is another number
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"2025"}}, [][2]string{{"/evs/shed/a.md", "of 2026\n"}}); strings.Contains(got, "2026") {
		t.Error(got)
	}
	if got := testNearText(&HarnessScriptSearch{Patterns: []string{"lamp|paint"}, PlainBars: true}, testNearFiles); !strings.Contains(got, `Without -E, grep looks for the | itself`) || !strings.Contains(got, "paint.md:1") {
		t.Error(got)
	}
}

func TestNearAnswersAName(t *testing.T) {
	got := testNearText(&HarnessScriptSearch{Patterns: []string{"*Lamp loan*"}, Names: true, Places: []string{"/evs/shed"}}, testNearFiles)
	want := `No name fits "*Lamp loan*". The nearest of 4 names:
  /evs/shed/loans.csv  1 of 2 words: loan
Names that hold each word: lamp 0, loan 1
Only names were looked at. To look inside the files: grep -rilE 'lamp|loan' /evs/shed`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// A search by name in vain looks inside those files, where its caller reads them, and says which hold the words.
func TestNearLooksInsideTheNamedFiles(t *testing.T) {
	for _, one := range []struct {
		pattern string
		unread  int
		want    string
	}{
		{"*blue lamps*", 0, `No name fits "*blue lamps*". Nor is there a word like it in 4 names.
What the files hold, of 4 files read:
  /evs/shed/list.md:2  2 of 2 words: blue, lamps   "- one lamp, blue, for the porch"
  /evs/shed/paint.md:1  1 of 2 words: blue   "blue paint"
Files that hold each word: blue 2, lamps 1`},
		{"*loan from orin*", 0, `No name fits "*loan from orin*". The nearest of 4 names:
  /evs/shed/loans.csv  1 of 3 words: loan
Names that hold each word: loan 1, from 0, orin 0
What the files hold, of 4 files read:
  /evs/shed/list.md:3  2 of 3 words: from, orin   "- ladder from Orin"
  /evs/shed/paint.md:2  2 of 3 words: from, orin   "brushes from Orin"
  /evs/shed/loans.csv:2  1 of 3 words: orin   "Orin,Lampe bleue,12"
Files that hold each word: loan 0, from 2, orin 3`},
		{"*zeppelin*", 0, `No name fits "*zeppelin*". Nor is there a word like it in 4 names.
There are 4 files: /evs/shed/list.md, /evs/shed/paint.md, /evs/shed/loans.csv, /evs/shed/rest.md
None of the files holds a word like it either.`},
		// one that couldn't be read may have it
		{"*zeppelin*", 1, `No name fits "*zeppelin*". Nor is there a word like it in 4 names.
There are 4 files: /evs/shed/list.md, /evs/shed/paint.md, /evs/shed/loans.csv, /evs/shed/rest.md
Only names were looked at. To look inside the files: grep -ril zeppelin /evs/shed`},
	} {
		near := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{one.pattern}, Names: true, Places: []string{"/evs/shed"}}, DefaultHarnessNearSettings(), testUnchecked, nil)
		for _, file := range testNearFiles {
			near.File(file[0])
		}
		inside := near.lookInside()
		near.unreadCount = one.unread
		for _, file := range testNearFiles[one.unread:] {
			inside.File(file[0])
			for i, line := range strings.Split(file[1], "\n") {
				inside.Line(i+1, []byte(line))
			}
		}
		if got := near.text(DefaultHarnessNoteSettings(), nil); got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", one.pattern, got, one.want)
		}
	}
}

// Where nothing is near, what is there: a few files by their names, many by their endings where an ending was looked for, by
// their folders otherwise.
func TestNearSaysWhatIsThere(t *testing.T) {
	many := [][2]string{{"/evs/shed/tools/", ""}}
	for i := range 9 {
		many = append(many, [2]string{fmt.Sprintf("/evs/shed/tools/%d.md", i), ""}, [2]string{fmt.Sprintf("/evs/shed/tools/old/%d.csv", i%2), ""})
	}
	many = append(many, [2]string{"/evs/shed/tools/list", ""})
	for _, one := range []struct {
		pattern string
		files   [][2]string
		want    string
	}{
		{"*.py", testNearFiles, "No name fits \"*.py\".\nThere are 4 files: /evs/shed/list.md, /evs/shed/paint.md, /evs/shed/loans.csv, /evs/shed/rest.md"},
		{"*.py", many, "No name fits \"*.py\".\nThere are 19 files: .csv 9, .md 9, no ending 1"},
		{"*.CSV", testNearFiles, "No name fits \"*.CSV\". The nearest of 4 names:\n  /evs/shed/loans.csv"},
		{"*zeppelin*", many, "No name fits \"*zeppelin*\". Nor is there a word like it in 20 names.\n" +
			"There are 19 files: /evs/shed/tools 10, /evs/shed/tools/old/ 9\nOnly names were looked at. To look inside the files: grep -ril zeppelin /evs/shed"},
		{"*zeppelin*", many[:1], "No name fits \"*zeppelin*\". Nor is there a word like it in 1 name.\nThere is no file there."},
	} {
		if got := testNearText(&HarnessScriptSearch{Patterns: []string{one.pattern}, Names: true, Places: []string{"/evs/shed"}}, one.files); got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", one.pattern, got, one.want)
		}
	}
}

// A pattern's words are those that a text has to have, whatever its operators are.
func TestNearWordsOfAPattern(t *testing.T) {
	settings := DefaultHarnessNearSettings()
	for _, one := range []struct {
		search *HarnessScriptSearch
		words  []string
	}{
		{&HarnessScriptSearch{Patterns: []string{`\bblue\s+lamps?\b`}}, []string{"blue", "lamp"}},
		{&HarnessScriptSearch{Patterns: []string{`[Bb]lue.*(lamp|torch)[0-9]{2,3}`}}, []string{"blue", "lamp", "torch"}},
		// how often something stands there, as grep takes it with backslashes
		{&HarnessScriptSearch{Patterns: []string{`[0-9]\{4\}-[0-9]\{2\} lamp`, `a\{1,\}torch\{,3\}`}}, []string{"lamp", "torch"}},
		{&HarnessScriptSearch{Patterns: []string{`(?i)Café\p{L}+`, "the café"}}, []string{"cafe"}},
		{&HarnessScriptSearch{Patterns: []string{`a?`}}, []string{}},
		{&HarnessScriptSearch{Patterns: []string{`[`, `\`, `{`, `[]`, `(?`, `x{`}}, []string{"x"}},
		{&HarnessScriptSearch{Patterns: []string{"*.csv"}, Names: true}, []string{"csv"}},
		{&HarnessScriptSearch{Patterns: []string{"blue? [Ll]amp*"}, Names: true}, []string{"blue", "lamp"}},
		{&HarnessScriptSearch{Patterns: []string{"a [b"}, Fixed: true}, []string{"a", "b"}},
	} {
		if words := harnessNearWords(one.search, settings); !slices.Equal(words, one.words) {
			t.Errorf("%q: %q", one.search.Patterns, words)
		}
	}
}

// A line is checked whole for what the person hid, and a word of that is none that is near.
func TestNearShowsNothingHidden(t *testing.T) {
	check := func(text string) string {
		return strings.ReplaceAll(text, "lantern "+strings.Repeat("k", 600), "[hidden]")
	}
	for _, word := range []string{"lanter", "lanternn", "blue lanterns"} {
		text := ""
		near := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{word}}, DefaultHarnessNearSettings(), check, func(search *harnessNearSearch, _ bool) {
			text = search.text(DefaultHarnessNoteSettings(), nil)
		})
		near.File("/evs/shed/a.md")
		near.Line(1, []byte("blue lantern "+strings.Repeat("k", 600)))
		near.End(false)
		if strings.Contains(text, "kkk") || strings.Contains(text, "  lantern ") {
			t.Errorf("%s: %s", word, text)
		}
	}
}

// The count ends at its bounds, and the answer says of how many files it is.
func TestNearIsBounded(t *testing.T) {
	files := [][2]string{}
	for i := range 300 {
		files = append(files, [2]string{fmt.Sprintf("/evs/shed/%03d.md", i), strings.Repeat("a blue thing and more of it ", 40) + "\x1b[2J\n"})
	}
	settings := DefaultHarnessNearSettings()
	settings.ByteCount = 100 * 1024
	near, text := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{"blue lamp"}}, settings, testUnchecked, nil), ""
	near.done = func(search *harnessNearSearch, _ bool) { text = search.text(DefaultHarnessNoteSettings(), nil) }
	for _, file := range files {
		near.File(file[0])
		near.Line(1, []byte(file[1]))
	}
	near.End(false)
	if !strings.Contains(text, "of the first 92 of 300 files searched:") || DefaultHarnessNoteSettings().ByteCount+200 < len(text) || strings.Contains(text, "\x1b") {
		t.Error(text)
	}
}

func BenchmarkNear(b *testing.B) {
	line := []byte("a line of some words, as they stand in most of the notes that a person keeps")
	near := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{"blue lamps from Oren"}}, DefaultHarnessNearSettings(), testUnchecked, nil)
	near.settings.ByteCount = 1 << 60
	near.File("/evs/shed/a.md")
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		near.Line(1, line)
	}
}

// SKL-21. What a command prints into a pipe is no file: nothing is said of what the files hold, of words or of days, and it isn't
// counted beside those that were searched.
func TestNearTakesAPipeForNoFile(t *testing.T) {
	for _, pattern := range []string{"brass anchor", "[0-9]{4}-[0-9]{2}-[0-9]{2}"} {
		search := &HarnessScriptSearch{Patterns: []string{pattern}}
		if text := testNearText(search, [][2]string{{"-", "a brass lamp\n4 June 2026\n"}}); text != "" {
			t.Errorf("%s in a pipe: %s", pattern, text)
		}
	}
	text := testNearText(&HarnessScriptSearch{Patterns: []string{"brass anchor"}}, [][2]string{{"-", "a brass lamp\n"}, {"/evs/shed/a.md", "an iron anchor\n"}})
	if !strings.Contains(text, "of 1 file searched") || !strings.Contains(text, "/evs/shed/a.md:1") || strings.Contains(text, "lamp") || strings.Contains(text, "standard input") {
		t.Errorf("beside a file: %s", text)
	}
}
