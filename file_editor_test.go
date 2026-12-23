//go:build !ios_extension && !sidecar_http

// Byte fixtures exercise the editor independently of the chosen store.
package sidecar

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"strings"
	"testing"
)

// Both unchanged and edited lines preserve their separators. A new line
// uses the file's own separator even on a different platform.
func TestFileEditorBytes(t *testing.T) {
	settings := DefaultFileEditorSettings()
	original := "\ufeffone\r\ntwo\n三\rfour"
	editor := fileEditorDecode([]byte(original), settings)
	if editor.text != "one\ntwo\n三\nfour" || editor.reason != "" {
		t.Fatalf("text %q %q", editor.text, editor.reason)
	}
	for _, pair := range [][2]string{
		{editor.text, original},
		{"one\nTWO\n三\nfour", "\ufeffone\r\nTWO\n三\rfour"},
		{"one\nextra\ntwo\n三\nfour", "\ufeffone\r\nextra\r\ntwo\n三\rfour"},
		{"one\n三\nfour", "\ufeffone\r\n三\rfour"},
		{"one\ntwo\n三\nfour\n", "\ufeffone\r\ntwo\n三\rfour\r\n"},
	} {
		got, err := editor.encode(pair[0])
		if err != nil || string(got) != pair[1] {
			t.Fatalf("save %q got %q want %q, %v", pair[0], got, pair[1], err)
		}
	}
	for _, raw := range [][]byte{nil, []byte("\r\n"), []byte("a\n\nb\r\n"), []byte("a\r"), []byte("last"), []byte("\ufeff")} {
		decoded := fileEditorDecode(raw, settings)
		got, err := decoded.encode(decoded.text)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("roundtrip %q to %q, %v", raw, got, err)
		}
	}
}

// A large file's text is held once and written once: neither a decode nor
// an encode takes room by the line, as a browser's Worker holds both beside
// the file's draft (DESIGN 18.4).
func TestFileEditorTextTakesItsOwnSize(t *testing.T) {
	settings := DefaultFileEditorSettings()
	content := bytes.Repeat([]byte("one line\n"), 200000)
	edited := "first\n" + string(content)
	// The least of a few runs, which nothing else in the process adds to.
	allocated := func(run func()) uint64 {
		least := uint64(math.MaxUint64)
		for range 5 {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			run()
			runtime.ReadMemStats(&after)
			least = min(least, after.TotalAlloc-before.TotalAlloc)
		}
		return least
	}
	for _, testCase := range []struct {
		name    string
		content []byte
		copies  uint64
	}{
		{name: "newlines", content: content, copies: 1},
		// Its separators and the line diff beside it.
		{name: "carriage returns", content: bytes.Replace(content, []byte("\n"), []byte("\r\n"), 1), copies: 16},
	} {
		var decoded *fileEditorText
		if got := allocated(func() { decoded = fileEditorDecode(testCase.content, settings) }); decoded.reason != "" || testCase.copies*uint64(len(content))*5/4 < got {
			t.Errorf("%s: decoding %d bytes took %d, %q", testCase.name, len(content), got, decoded.reason)
		}
		var data []byte
		var err error
		if got := allocated(func() { data, err = decoded.encode(edited) }); err != nil || testCase.copies*uint64(len(edited))*5/4 < got {
			t.Errorf("%s: encoding %d bytes took %d, %v", testCase.name, len(edited), got, err)
		}
		if wanted := len(edited) + 2*(len(testCase.content)-len(content)); len(data) != wanted {
			t.Errorf("%s: %d bytes, want %d", testCase.name, len(data), wanted)
		}
	}
}

// Emptying a file is an edit, which is not the lack of one.
func TestFileEditorEmptiedTextIsAnEdit(t *testing.T) {
	for _, raw := range []string{"one\n", "one\r\n"} {
		data, err := fileEditorDecode([]byte(raw), DefaultFileEditorSettings()).encode("")
		if err != nil || data == nil || len(data) != 0 {
			t.Fatalf("emptied %q to %q, nil %t, %v", raw, data, data == nil, err)
		}
	}
}

// The card never splits a character or prints a binary as text.
func TestFileEditorCardLimits(t *testing.T) {
	settings := DefaultFileEditorSettings()
	preview := func(text string) string { return fileEditorDecode([]byte(text), settings).preview(settings) }
	if preview("1\n2\n3\n4\n5\n6") != "1\n2\n3\n4\n5" || preview(strings.Repeat("語", 401)) != strings.Repeat("語", 400) {
		t.Fatal("preview over limit")
	}
	settings.EditByteCount = 4
	settings.ReadByteCount = 8
	for _, pair := range [][2]string{{"12345", "12345"}, {"123456789", ""}, {"bad\x00", ""}, {"bad\xff", ""}, {"\xff\xfea\x00", "a"}, {"\xfe\xff\x00b", "b"}} {
		view := fileEditorDecode([]byte(pair[0]), settings)
		if view.reason == "" || view.text != pair[1] {
			t.Fatalf("view %q, %q", view.text, view.reason)
		}
		if _, err := view.encode("x"); !errors.Is(err, ErrFileEditorReadOnly) {
			t.Fatal(err)
		}
	}
	view := fileEditorDecode([]byte("a\r\nb"), settings)
	if view.reason != "" {
		t.Fatal("limit exclusive")
	}
	if _, err := view.encode("a\nb\n"); !errors.Is(err, ErrFileEditorReadOnly) {
		t.Fatal("omitted newline bytes")
	}
}

// A shared unique line makes these edits independent. Adjacent changes,
// overlaps and ambiguous repeated anchors need the person's decision.
func TestFileEditorSafeMerges(t *testing.T) {
	for _, c := range []struct{ base, mine, theirs, merged string }{
		{base: "a\nanchor\nb\n", mine: "A\nanchor\nb\n", theirs: "a\nanchor\nB\n", merged: "A\nanchor\nB\n"},
		{base: "one", mine: "both", theirs: "both", merged: "both"},
		{base: "one", mine: "one", theirs: "new", merged: "new"},
		{base: "a\nb\n", mine: "A\nb\n", theirs: "a\nB\n"},
		{base: "old", mine: "mine", theirs: "theirs"},
		{base: "a\nrepeat\nb\nrepeat\n", mine: "A\nrepeat\nb\nrepeat\n", theirs: "a\nrepeat\nB\nrepeat\n"},
	} {
		got := fileEditorMerge([]byte(c.base), []byte(c.mine), []byte(c.theirs))
		if c.merged != "" {
			if len(got.Regions) > 0 || string(got.Content) != c.merged {
				t.Fatalf("clean %q, want %q", got.Content, c.merged)
			}
		} else if len(got.Regions) == 0 || !fileEditorUnresolved(string(got.Content)) {
			t.Fatalf("silent merge %q", got.Content)
		}
	}
	for _, marker := range []string{"<<<<<<< Mine", "||||||| Opened", "=======", ">>>>>>> Theirs"} {
		if !fileEditorUnresolved("ok\n" + marker + "\n") {
			t.Fatalf("accepted leftover %q", marker)
		}
	}
}
