//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"fmt"
	"strings"
	"testing"
)

func testChange(path string, before string, after string) *harnessChange {
	return &harnessChange{path: path, stood: true, version: 3, before: &before, after: &after}
}

// Each way that a file changes has one line that says it, and the lines of the file that differ.
func TestChangedTextSaysWhatChanged(t *testing.T) {
	list := "who,place\nOren,pine\nTamsin,pineapple\nWren,oak\n"
	text := func(text string) *string { return &text }
	const kept = "\nversion 3 of it is kept: ur evs read /evs/shed/a.md --version 3"
	const listKept = "\nversion 3 of it is kept: ur evs read /evs/shed/list.csv --version 3"
	for _, one := range []struct {
		change *harnessChange
		want   string
	}{
		{change: testChange("/evs/shed/list.csv", list, strings.ReplaceAll(list, "pine", "ash")),
			want: "changed /evs/shed/list.csv: 2 lines changed\n  2 - \"Oren,pine\"\n  2 + \"Oren,ash\"\n  3 - \"Tamsin,pineapple\"\n  3 + \"Tamsin,ashapple\"" + listKept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "one\ntwo\nthree\n"), want: "changed /evs/shed/a.md: 1 line added\n  3 + \"three\"" + kept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "two\n"), want: "changed /evs/shed/a.md: 1 line taken out\n  1 - \"one\"" + kept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "one\ntwo\n"), want: "Nothing was changed: /evs/shed/a.md was saved again as it was"},
		{change: testChange("/evs/shed/a.md", "one\ntwo", "one\ntwo\n"), want: "changed /evs/shed/a.md: only the newline at its end" + kept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", ""), want: "emptied /evs/shed/a.md, which had 2 lines" + kept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "three\n"),
			want: "wrote over /evs/shed/a.md: 2 lines before, 1 now, none of them the same\n  1 - \"one\"\n  1 + \"three\"\n  2 - \"two\"" + kept},
		{change: testChange("/evs/shed/a.bin", "\xff\x00", "\xff"), want: "changed /evs/shed/a.bin: 2 bytes before, 1 byte now\nversion 3 of it is kept: ur evs read /evs/shed/a.bin --version 3"},
		// what stood there isn't the caller's to see
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, version: 3, after: text("three\n")}, want: "changed /evs/shed/a.md, 1 line now" + kept},
		{change: &harnessChange{path: "/evs/shed/my list.md", stood: true, version: 2, removed: true}, want: "deleted /evs/shed/my list.md\nversion 2 of it is kept: ur evs read '/evs/shed/my list.md' --version 2"},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, removed: true, movedTo: "/evs/attic/b.md", beside: []string{"c.md", "old/"}},
			want: "moved /evs/shed/a.md to /evs/attic/b.md\n/evs/attic now holds 2 files and 1 folder: b.md, c.md, old/"},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, version: 2, removed: true, isLast: true},
			want: "deleted /evs/shed/a.md\nnothing is left in /evs/shed\nversion 2 of it is kept: ur evs read /evs/shed/a.md --version 2"},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, version: 2, removed: true, isLast: true, isFolderGone: true, isOwn: true},
			want: "deleted /evs/shed/a.md, which this run had put there\nthe folder /evs/shed is gone with it"},
		// moved there by the run, it is still the person's
		{change: &harnessChange{path: "/evs/shed/old/a.md", stood: true, version: 2, removed: true, origin: "/evs/shed/a.md"},
			want: "deleted /evs/shed/old/a.md, your person's, which was /evs/shed/a.md before this run\nversion 2 of it is kept: ur evs read /evs/shed/a.md --version 2"},
		// what is odd about what is left
		{change: testChange("/evs/shed/a.md", "- lamp\n- rope\n\n- oar\n", "- lamp\n- \n\n- lamp\n"),
			want: "changed /evs/shed/a.md: 2 lines changed\n  line 2 is still there, with nothing left on it but \"- \"\n  2 - \"- rope\"\n  2 + \"- \"\n  4 - \"- oar\"\n  4 + \"- lamp\"" + kept},
		{change: testChange("/evs/shed/a.md", "- lamp\n- rope\n- oar\n", "- lamp\n\n- lamp\n- lamp\n"),
			want: "changed /evs/shed/a.md: 1 line changed, 1 line added, 1 line taken out\n  a blank line is left where line 2 was\n  lines 3 and 4 are the same now\n  2 - \"- rope\"\n  3 - \"- oar\"\n  3 + \"- lamp\"\n  4 + \"- lamp\"" + kept},
		{change: testChange("/evs/shed/a.md", "rope\nrope\n", "oar\noar\n"), want: "wrote over /evs/shed/a.md: 2 lines before, 2 now, none of them the same\n  1 - \"rope\"\n  1 + \"oar\"\n  2 - \"rope\"\n  2 + \"oar\"" + kept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "one\n\n\ntwo\n"), want: "changed /evs/shed/a.md: only blank lines" + kept},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "one\n\ntwo\nthree\n"), want: "changed /evs/shed/a.md: 1 line added\n  4 + \"three\"" + kept},
		// a draft of its own
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, version: 3, isOwn: true, before: text("one\ntwo\n"), after: text("one\nthree\n")},
			want: "changed /evs/shed/a.md: 1 line changed\n  2 + \"three\""},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, version: 3, isOwn: true, before: text("one\ntwo\nrope\n"), after: text("one\nthree\n")},
			want: "changed /evs/shed/a.md: 1 line changed, 1 line taken out\n  2 + \"three\""},
		{change: &harnessChange{path: "/evs/shed/n.csv", after: text("who,sum\nOren,1\n"), isGiven: func(string) bool { return true }}, want: "new /evs/shed/n.csv, 2 lines (columns who,sum)"},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, removed: true, movedTo: "/tmp/a.md", isOutside: true},
			want: "moved /evs/shed/a.md to /tmp/a.md, out of your person's files"},
		{change: &harnessChange{path: "/evs/shed/n.md", after: text("one\ntwo\n"), beside: []string{}, isGiven: func(line string) bool { return line == "one" }},
			want: "new /evs/shed/n.md, 2 lines\n  2 + \"two\"\n/evs/shed holds nothing else"},
		{change: &harnessChange{path: "/evs/shed/n.md", after: text("one\n"), beside: []string{"b.md", "z.md"}, isGiven: func(string) bool { return true }},
			want: "new /evs/shed/n.md, 1 line\n/evs/shed now holds 3 files: b.md, n.md, z.md"},
		{change: &harnessChange{path: "/evs/shed/n.csv", after: text("who,sum\nOren,9\nWren,\"1,200\"\nTamsin,1201.5\n"), isGiven: func(string) bool { return true }},
			want: "new /evs/shed/n.csv, 4 lines (columns who,sum)\n  its rows go by sum, the smallest first"},
		{change: &harnessChange{path: "/evs/shed/n.csv", after: text("day,sum\n2026-03-01,9\n2026-02-01,12\n2025-12-31,1\n"), isGiven: func(string) bool { return true }},
			want: "new /evs/shed/n.csv, 4 lines (columns day,sum)\n  its rows go by day, the latest first"},
	} {
		if got := harnessChangedText([]*harnessChange{one.change}, 0, DefaultHarnessNoteSettings(), testUnchecked); got != one.want {
			t.Errorf("got\n%s\nwant\n%s", got, one.want)
		}
	}
}

func testUnchecked(text string) string { return text }

// What the person hid is out of a text before a line of it is taken or cut, however long it is and over however many lines.
func TestChangedTextIsCheckedWhole(t *testing.T) {
	check := func(text string) string {
		return strings.ReplaceAll(strings.ReplaceAll(text, "first\nsecond\nthird", "[hidden]"), strings.Repeat("k", 300), "[hidden]")
	}
	for _, one := range [][3]string{
		{"a\n", "a\nkey " + strings.Repeat("k", 300) + " end\n", "changed /evs/shed/a.md: 1 line added\n  2 + \"key [hidden] end\""},
		{"a\nfirst\nsecond\nthird\n", "a\n", "changed /evs/shed/a.md: 1 line taken out\n  2 - \"[hidden]\""},
		{strings.Repeat("k", 300), "[hidden]", "changed /evs/shed/a.md, only in what is hidden here"},
	} {
		if got := harnessChangedText([]*harnessChange{testChange("/evs/shed/a.md", one[0], one[1])}, 0, DefaultHarnessNoteSettings(), check); got != one[2]+"\nversion 3 of it is kept: ur evs read /evs/shed/a.md --version 3" {
			t.Errorf("got\n%s\nwant\n%s", got, one[2])
		}
	}
}

// A table that was made with another's header among its rows, or without one, is said to be so.
func TestChangedTextKnowsATableWithoutItsHeader(t *testing.T) {
	table := func(name string, content string) *harnessRememberedTable {
		return harnessTableToRemember(name, ToolTableOf(name, []byte(content)), [3]string{})
	}
	paid := table("/evs/shed/1/a.csv", "day,who,sum\n2025-05-04,Oren,12.5\n2025-05-09,Tamsin,8\n2025-05-11,Oren,1\n")
	sources := []*harnessRememberedTable{paid}
	made := func(content string) string {
		return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &content, sources: sources,
			readPaths: []string{"/evs/shed/1/a.csv", "/evs/shed/2/a.csv"}, isGiven: func(string) bool { return true }}}, 0, DefaultHarnessNoteSettings(), testUnchecked)
	}
	const first = "new /evs/shed/sums.csv, 3 lines, after reading 2 files: /evs/shed/1/a.csv, /evs/shed/2/a.csv"
	firstOfTwo := strings.Replace(first, "3 lines", "2 lines", 1)
	for content, want := range map[string]string{
		// among the values, before them all, and after them all
		"Oren,12.5\nwho,0\nTamsin,8\n": first + "\n  it has no header: line 1 is a row already, \"Oren,12.5\". /evs/shed/1/a.csv has one: day,who,sum\n  line 2 is the header of a file that was read, counted as a row: \"who,0\"",
		"who,0\nOren,12.5\nTamsin,8\n": first + "\n  it has no header of its own\n  line 1 is the header of a file that was read, counted as a row: \"who,0\"",
		"Oren,12.5\nTamsin,8\nwho,0\n": first + "\n  it has no header: line 1 is a row already, \"Oren,12.5\". /evs/shed/1/a.csv has one: day,who,sum\n  line 3 is the header of a file that was read, counted as a row: \"who,0\"",
		"name,all\nOren,12.5\nwho,0\n": first + " (columns name,all)\n  line 3 is the header of a file that was read, counted as a row: \"who,0\"",
		"who,all\nOren,12.5\nwho,0\n":  first + " (columns who,all)\n  line 3 is the header once more, counted as a row: \"who,0\"",
		"who,all\nOren,12.5\nsum,20\n": first + " (columns who,all)",
		// a summary, whose rows are called after columns
		"rows,3\nsum,21.5\n":    firstOfTwo,
		"Oren,13.5\nTamsin,8\n": firstOfTwo + "\n  it has no header: line 1 is a row already, \"Oren,13.5\". /evs/shed/1/a.csv has one: day,who,sum",
	} {
		if got := made(content); got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	}
	// made from a list that has none itself, and from nothing
	sources = []*harnessRememberedTable{table("/evs/shed/plain.csv", "Oren,1\nWren,2\n")}
	if got := made("Oren,3\nWren,5\n"); got != firstOfTwo {
		t.Errorf("a list that wants none:\n%s", got)
	}
	sources = nil
	if got := made("Oren,3\nWren,5\n"); got != firstOfTwo+"\n  it has no header: line 1 is a row already, \"Oren,3\"" {
		t.Errorf("made from nothing:\n%s", got)
	}
	// one too large to be kept whole is known by some of its values
	large := *paid
	large.rows, large.isWhole = paid.rows[:1], false
	sources = []*harnessRememberedTable{&large}
	if got := made("Oren,3\nTamsin,5\nwho,0\n"); !strings.Contains(got, "line 3 is the header of a file that was read") {
		t.Errorf("made from a large one:\n%s", got)
	}
}

// Several files are counted first, what is odd about one stands before its lines, a folder is told of once, and files that
// were saved as they were come last.
func TestChangedTextOfSeveralFiles(t *testing.T) {
	names := []string{}
	for i := range 20 {
		names = append(names, fmt.Sprintf("%02d.md", i))
	}
	changes := []*harnessChange{
		testChange("/evs/shed/same.md", "one\n", "one\n"), testChange("/evs/shed/sums.csv", "who,sum\nOren,1\nWren,2\nTamsin,3\n", "who,sum\nOren,1\nwho,sum\nTamsin,3\n"),
		testChange("/evs/shed/too.md", "two\n", "two\n"),
		{path: "/evs/shed/new/a.md", stood: true, removed: true, movedTo: "/evs/attic/a.md", beside: []string{"a.md", "b.md", "old/"}},
		{path: "/evs/shed/new/b.md", stood: true, removed: true, movedTo: "/evs/attic/b.md", beside: []string{"a.md", "b.md", "old/"}, isLast: true},
		{path: "/evs/shed/x.md", stood: true, removed: true, movedTo: "/evs/many/10x.md", beside: names},
	}
	want := `changed 1 file, 1 line; moved 3 files; 1 more was read and stays as it was
what stood there before is kept, as of /evs/shed/sums.csv: ur evs read /evs/shed/sums.csv --version 3
changed /evs/shed/sums.csv: 1 line changed (columns who,sum)
  line 3 is the header once more, counted as a row: "who,sum"
  3 - "Wren,2"
  3 + "who,sum"
moved /evs/shed/new/a.md to /evs/attic/a.md
/evs/attic now holds 2 files and 1 folder: a.md, b.md, old/
moved /evs/shed/new/b.md to /evs/attic/b.md
nothing is left in /evs/shed/new
moved /evs/shed/x.md to /evs/many/10x.md
/evs/many now holds 21 files: …, 08.md, 09.md, 10.md, 10x.md, 11.md, 12.md, …
2 files were saved again as they were: /evs/shed/same.md, /evs/shed/too.md`
	if got := harnessChangedText(changes, 1, DefaultHarnessNoteSettings(), testUnchecked); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// What is said stays short, whatever was changed, and nothing in a name or a line breaks out of its line.
func TestChangedTextIsBounded(t *testing.T) {
	settings := DefaultHarnessNoteSettings()
	changes := []*harnessChange{}
	for i := range 40 {
		changes = append(changes, testChange(fmt.Sprintf("/evs/shed/%d.md", i), strings.Repeat("long ", 500), strings.Repeat("long ", 400)+"end"))
	}
	text := harnessChangedText(changes, 0, settings, testUnchecked)
	if settings.ByteCount+40 < len(text) || !strings.Contains(text, " more files") || !strings.Contains(text, "…") {
		t.Errorf("%d bytes:\n%s", len(text), text)
	}
	// what else is to be known stands behind the counting line and takes no file's place
	note := strings.Repeat("a note ", 60)
	head, lines, _ := strings.Cut(text, "\n")
	if noted := harnessChangedTextWith([]string{note}, changes, 0, settings, testUnchecked); noted != head+"\n"+note+"\n"+lines {
		t.Errorf("with a note:\n%s", noted)
	}
	moved, content := []*harnessChange{}, "x\n"
	for i := range 40 {
		moved = append(moved, &harnessChange{path: fmt.Sprintf("/evs/shed/%d.md", i), stood: true, removed: true, movedTo: fmt.Sprintf("/evs/attic/%d.md", i), beside: []string{}})
	}
	if text := harnessChangedText(moved, 0, settings, testUnchecked); text != "moved 40 files from /evs/shed to /evs/attic: 0.md, 1.md, 2.md, 3.md, 4.md, 5.md and 34 more\n/evs/attic holds nothing else" {
		t.Error(text)
	}
	after := "a\x1b[2J\u202eb\n"
	if text := harnessChangedText([]*harnessChange{{path: "/evs/shed/a\nb.md", stood: true, before: &content, after: &after}}, 0, settings, testUnchecked); strings.Count(text, "\n") != 2 || strings.ContainsAny(text, "\x1b\u202e") {
		t.Errorf("%q", text)
	}
}
