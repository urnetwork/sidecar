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
	list := "who,place\nOren,Quay 4\nTamsin,Quay 41\nWren,Mill 2\n"
	text := func(text string) *string { return &text }
	for _, one := range []struct {
		change *harnessChange
		want   string
	}{
		{change: testChange("/evs/shed/list.csv", list, strings.ReplaceAll(list, "Quay 4", "Pier 9")),
			want: "changed /evs/shed/list.csv: 2 lines changed (columns who,place)\n  2 - Oren,Quay 4\n  2 + Oren,Pier 9\n  3 - Tamsin,Quay 41\n  3 + Tamsin,Pier 91"},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "one\ntwo\nthree\n"), want: "changed /evs/shed/a.md: 1 line added\n  3 + three"},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "two\n"), want: "changed /evs/shed/a.md: 1 line taken out\n  1 - one"},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "one\ntwo\n"), want: "saved /evs/shed/a.md again, and nothing in it changed"},
		{change: testChange("/evs/shed/a.md", "one\ntwo", "one\ntwo\n"), want: "changed /evs/shed/a.md: only the newline at its end"},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", ""), want: "emptied /evs/shed/a.md, which had 2 lines. Version 3 of it is kept: ur evs read /evs/shed/a.md --version 3"},
		{change: testChange("/evs/shed/a.md", "one\ntwo\n", "three\n"),
			want: "wrote over /evs/shed/a.md: 2 lines before, 1 now, none of them the same. Version 3 of it is kept: ur evs read /evs/shed/a.md --version 3\n  1 - one\n  1 + three\n  2 - two"},
		{change: testChange("/evs/shed/a.bin", "\xff\x00", "\xff"), want: "changed /evs/shed/a.bin: 2 bytes before, 1 byte now"},
		// what stood there isn't the caller's to see
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, version: 3, after: text("three\n")}, want: "changed /evs/shed/a.md, 1 line now"},
		{change: &harnessChange{path: "/evs/shed/my list.md", stood: true, version: 2, removed: true}, want: "deleted /evs/shed/my list.md. Version 2 of it is kept: ur evs read '/evs/shed/my list.md' --version 2"},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, removed: true, movedTo: "/evs/attic/b.md", beside: []string{"c.md", "old/"}},
			want: "moved /evs/shed/a.md to /evs/attic/b.md. Beside it: c.md, old/"},
		{change: &harnessChange{path: "/evs/shed/a.md", stood: true, removed: true, movedTo: "/tmp/a.md", isOutside: true},
			want: "moved /evs/shed/a.md to /tmp/a.md, out of your person's files"},
		{change: &harnessChange{path: "/evs/shed/n.md", after: text("one\ntwo\n"), beside: []string{}, isGiven: func(line string) bool { return line == "one" }},
			want: "new /evs/shed/n.md, 2 lines. Nothing else is in its folder\n  2 + two"},
	} {
		if got := harnessChangedText([]*harnessChange{one.change}, DefaultHarnessNoteSettings(), testUnchecked); got != one.want {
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
		{"a\n", "a\nkey " + strings.Repeat("k", 300) + " end\n", "changed /evs/shed/a.md: 1 line added\n  2 + key [hidden] end"},
		{"a\nfirst\nsecond\nthird\n", "a\n", "changed /evs/shed/a.md: 1 line taken out\n  2 - [hidden]"},
		{strings.Repeat("k", 300), "[hidden]", "changed /evs/shed/a.md, only in what is hidden here"},
	} {
		if got := harnessChangedText([]*harnessChange{testChange("/evs/shed/a.md", one[0], one[1])}, DefaultHarnessNoteSettings(), check); got != one[2] {
			t.Errorf("got\n%s\nwant\n%s", got, one[2])
		}
	}
}

// A table that was made with another's header among its rows, or without one, is said to be so.
func TestChangedTextKnowsATableWithoutItsHeader(t *testing.T) {
	made := func(content string) string {
		return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &content, columns: []string{"day", "who", "sum"},
			readPaths: []string{"/evs/shed/1/a.csv", "/evs/shed/2/a.csv"}, isGiven: func(string) bool { return true }}}, DefaultHarnessNoteSettings(), testUnchecked)
	}
	const first = "new /evs/shed/sums.csv, 3 lines, after reading 2 files: /evs/shed/1/a.csv, /evs/shed/2/a.csv"
	for content, want := range map[string]string{
		"Oren,12.5\nwho,0\nTamsin,8\n": first + "\n  its first row isn't a header: Oren,12.5\n  line 2 holds a header's words, not a row's: who,0",
		"who,all\nOren,12.5\nwho,0\n":  first + "\n  line 3 holds a header's words, not a row's: who,0",
		"who,all\nOren,12.5\nsum,20\n": first,
	} {
		if got := made(content); got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	}
}

// What is said stays short, whatever was changed, and nothing in a name or a line breaks out of its line.
func TestChangedTextIsBounded(t *testing.T) {
	settings := DefaultHarnessNoteSettings()
	changes := []*harnessChange{}
	for i := range 40 {
		changes = append(changes, testChange(fmt.Sprintf("/evs/shed/%d.md", i), strings.Repeat("long ", 500), strings.Repeat("long ", 400)+"end"))
	}
	text := harnessChangedText(changes, settings, testUnchecked)
	if settings.ByteCount+40 < len(text) || !strings.Contains(text, " more files") || !strings.Contains(text, "…") {
		t.Errorf("%d bytes:\n%s", len(text), text)
	}
	moved, content := []*harnessChange{}, "x\n"
	for i := range 40 {
		moved = append(moved, &harnessChange{path: fmt.Sprintf("/evs/shed/%d.md", i), stood: true, removed: true, movedTo: fmt.Sprintf("/evs/attic/%d.md", i), beside: []string{}})
	}
	if text := harnessChangedText(moved, settings, testUnchecked); text != "moved 40 files from /evs/shed to /evs/attic: 0.md, 1.md, 2.md, 3.md, 4.md, 5.md and 34 more" {
		t.Error(text)
	}
	after := "a\x1b[2J\u202eb\n"
	if text := harnessChangedText([]*harnessChange{{path: "/evs/shed/a\nb.md", stood: true, before: &content, after: &after}}, settings, testUnchecked); strings.Count(text, "\n") != 2 || strings.ContainsAny(text, "\x1b\u202e") {
		t.Errorf("%q", text)
	}
}
