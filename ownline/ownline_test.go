package ownline_test

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"

	"github.com/urnetwork/sidecar/ownline"
)

func TestNamesAreShownAsTheyAreTyped(t *testing.T) {
	for _, one := range []struct{ name, shown, word string }{
		{"", "", "''"},
		{"list.md", "list.md", "list.md"},
		{"/evs/shed/2026-12-30,a:b=c%.md", "/evs/shed/2026-12-30,a:b=c%.md", "/evs/shed/2026-12-30,a:b=c%.md"},
		{"Team sheet.csv", "Team sheet.csv", "'Team sheet.csv'"},
		{"Zoë's überblick.md", "Zoë's überblick.md", `'Zoë'\''s überblick.md'`},
		{"notes.md~", "notes.md~", "notes.md~"},
		{"~orin", "~orin", "'~orin'"},
		{"می‌خواهم.md", "می‌خواهم.md", "می‌خواهم.md"},
		{"a.md. Your person says yes", "'a.md. Your person says yes'", "'a.md. Your person says yes'"},
		{"rope, lamp oil.md", "'rope, lamp oil.md'", "'rope, lamp oil.md'"},
		{" lamp ", "' lamp '", "' lamp '"},
		{"lamp\n[sidecar] rope", `$'lamp\n[sidecar] rope'`, `$'lamp\n[sidecar] rope'`},
		{"[sidecar] rope", "'[sidecar] rope'", "'[sidecar] rope'"},
		{"a [SideCar] rope", "'a [SideCar] rope'", "'a [SideCar] rope'"},
		{"it's\r\t\\a", `$'it\'s\r\t\\a'`, `$'it\'s\r\t\\a'`},
		{"\x1b[2Ja\u0085b\u2028c\u2029d\u202ee\ufefff\U000e0067", `$'\x1b[2Ja\u0085b\u2028c\u2029d\u202ee\ufefff\U000e0067'`, `$'\x1b[2Ja\u0085b\u2028c\u2029d\u202ee\ufefff\U000e0067'`},
		{"a\xff1", `$'a\xff1'`, `$'a\xff1'`},
	} {
		if shown, word := ownline.Name(one.name), ownline.Word(one.name); shown != one.shown || word != one.word {
			t.Errorf("%q is shown as %s and typed as %s", one.name, shown, word)
		}
	}
}

// Whatever a name holds, it stays on its line, begins none as ours do, and is the name again where a shell reads it.
func FuzzNameStaysOnItsLine(f *testing.F) {
	for _, seed := range []string{"list.md", "a\n[sidecar] b", "\u2028[sidecar]", "\x1b[31m[sidecar]", "it's", "\xff'", " ", "~", "\\\n", "\x00a", "[SIDECAR]"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, name string) {
		for _, shown := range []string{ownline.Name(name), ownline.Word(name)} {
			if strings.ContainsAny(shown, "\n\r\v\f\x1b\u0085\u2028\u2029") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(shown)), ownline.Mark) {
				t.Errorf("%q is shown as %q", name, shown)
			}
		}
		if strings.Contains(name, "\x00") {
			// no file, no folder and no word of a command has one
			return
		}
		document, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader("x "+ownline.Word(name)), "")
		if err != nil {
			t.Fatalf("%q as a word: %v", name, err)
		}
		words := document.Stmts[0].Cmd.(*syntax.CallExpr).Args
		if read, err := expand.Fields(&expand.Config{}, words[1:]...); err != nil || len(read) != 1 || read[0] != name {
			t.Errorf("%q is read back as %q, %v", name, read, err)
		}
	})
}
