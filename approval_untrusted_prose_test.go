//go:build !ios_extension

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// A sentence keeps the characters that spelling and emoji need, where they need them, and shows every other one.
func TestApprovalUntrustedProse(t *testing.T) {
	for _, test := range []struct{ text, shown string }{
		{"Push it to main?\nIt can't be undone.", "Push it to main?\nIt can't be undone."},
		{"", ""},
		// Persian, "I want to" and "I go to the houses": the joiner is part of the spelling
		{"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"},
		{"\u062e\u0627\u0646\u0647\u200c\u0647\u0627 \u0645\u06cc\u200c\u0631\u0648\u0645", "\u062e\u0627\u0646\u0647\u200c\u0647\u0627 \u0645\u06cc\u200c\u0631\u0648\u0645"},
		// Hindi and Sinhala: after a virama
		{"\u0915\u094d\u200d\u0937", "\u0915\u094d\u200d\u0937"},
		{"\u0930\u093e\u091c\u094d\u200c\u092f", "\u0930\u093e\u091c\u094d\u200c\u092f"},
		{"\u0dc1\u0dca\u200d\u0dbb\u0dd3", "\u0dc1\u0dca\u200d\u0dbb\u0dd3"},
		// Malayalam: at the end of the word
		{"\u0d05\u0d35\u0d28\u0d4d\u200d", "\u0d05\u0d35\u0d28\u0d4d\u200d"},
		// emoji: a programmer, a family, a burning heart, a skin tone, a keycap, a sign
		{"\U0001f469\u200d\U0001f4bb", "\U0001f469\u200d\U0001f4bb"},
		{"\U0001f468\u200d\U0001f469\u200d\U0001f467", "\U0001f468\u200d\U0001f469\u200d\U0001f467"},
		{"\u2764\ufe0f\u200d\U0001f525", "\u2764\ufe0f\u200d\U0001f525"},
		{"\U0001f469\U0001f3fd\u200d\U0001f680", "\U0001f469\U0001f3fd\u200d\U0001f680"},
		{"1\ufe0f\u20e3 \u00a9\ufe0f", "1\ufe0f\u20e3 \u00a9\ufe0f"},

		// never where nothing needs them
		{"pay\u200cpal", `pay\u{200C}pal`},
		{"pay\u200dpal", `pay\u{200D}pal`},
		{"\u0440\u0430\u200c\u0443", "\u0440\u0430\\u{200C}\u0443"},
		{"\u03b1\u200c\u03b2", "\u03b1\\u{200C}\u03b2"},
		{"1\u200c0", `1\u{200C}0`},
		{"1\ufe0f0", `1\u{FE0F}0`},
		{"yes\ufe0f", `yes\u{FE0F}`},
		{"\u200cyes", `\u{200C}yes`},
		{"\u0645\u06cc\u200cpal", "\u0645\u06cc\\u{200C}pal"},
		{"\u0645\u06cc\u200c", "\u0645\u06cc\\u{200C}"},
		{"\u0915\u094d\u200dpal", "\u0915\u094d\\u{200D}pal"},
		{"\u0915\u094d\u200c\u0645", "\u0915\u094d\\u{200C}\u0645"},
		{"\u0645\u06cc\u200c\u200c\u062e", "\u0645\u06cc\\u{200C}\\u{200C}\u062e"},
		{"\u2764\ufe0f\ufe0f", "\u2764\ufe0f\\u{FE0F}"},
		{"\U0001f469\u200d", "\U0001f469\\u{200D}"},
		{"\U0001f469\u200dx", "\U0001f469\\u{200D}x"},
		{"\u845b\U000e0100", "\u845b\\u{E0100}"},
		// and all others as the full rule has them
		{"a\u202eb\u200bc\u00add", `a\u{202E}b\u{200B}c\u{00AD}d`},
		{"a\tb\r\nc", "a\\u{0009}b\\u{000D}\nc"},
		{"a\u2028b\u3164c\xff", `a\u{2028}b\u{3164}c\x{FF}`},
		{`C:\new \u{202E}`, `C:\\new \\u{202E}`},
		// two empty lines stay, and no further one, of spaces neither
		{"a\n\n\nb\n\n\nc", "a\n\n\nb\n\n\nc"},
		{"a\n\n\n\nb", "a\n\n\n\\u{000A}b"},
		{"a\n \n\u00a0\n\u2800\n\nb", "a\n \n\u00a0\n\u2800\\u{000A}\\u{000A}b"},
		{"\n\n\n\nb", "\n\n\\u{000A}\\u{000A}b"},
		{"yes" + strings.Repeat("\n", 300) + "and delete it", "yes\n\n\n" + strings.Repeat(`\u{000A}`, 297) + "and delete it"},
	} {
		if shown := ApprovalUntrustedProse(test.text); shown != test.shown {
			t.Errorf("%+q is shown as %+q, not %+q", test.text, shown, test.shown)
		}
	}
	// text that needs no care is the full rule's, line by line
	for _, text := range []string{"plain", "a\nb\n", "\u202e\n\ufffd"} {
		if shown := ApprovalUntrustedProse(text); shown != strings.Join(ApprovalUntrustedLines(text), "\n") {
			t.Errorf("%+q is shown as %+q", text, shown)
		}
	}
}

// Two answers that a person could not tell apart show what tells them apart; the others stay as they are.
func TestApprovalUntrustedChoices(t *testing.T) {
	joined, apart := "\u0645\u06cc\u200c\u0631\u0648\u0645", "\u0645\u06cc\u0631\u0648\u0645"
	for _, test := range []struct{ texts, shown []string }{
		{[]string{joined, "Stop"}, []string{joined, "Stop"}},
		{[]string{joined, apart, "Stop"}, []string{"\u0645\u06cc\\u{200C}\u0631\u0648\u0645", apart, "Stop"}},
		{[]string{"\u2764\ufe0f", "\u2764"}, []string{"\u2764\\u{FE0F}", "\u2764"}},
		{[]string{"Yes", "Yes\u200b"}, []string{"Yes", `Yes\u{200B}`}},
		{[]string{"Yes\nand delete it", "No"}, []string{`Yes\u{000A}and delete it`, "No"}},
		// apart by their spaces alone
		{[]string{"Yes", "Yes ", "Yes\t"}, []string{"Yes", `Yes\u{0020}`, `Yes\u{0009}`}},
		{[]string{"to a b", "to a  b", "to a\u00a0b"}, []string{"to a b", `to a \u{0020}b`, `to a\u{00A0}b`}},
		{[]string{"ab", "a b"}, []string{"ab", "a b"}},
		// the same twice has nothing to tell apart
		{[]string{joined, joined}, []string{joined, joined}},
		{nil, []string{}},
	} {
		if shown := ApprovalUntrustedChoices(test.texts); !slices.Equal(shown, test.shown) {
			t.Errorf("%+q are shown as %+q, not %+q", test.texts, shown, test.shown)
		}
	}
}

// Code beside an answer keeps its indentation, and no tab can push its text out of sight.
func TestApprovalUntrustedPreviews(t *testing.T) {
	for _, test := range []struct{ texts, shown []string }{
		{[]string{"func a() {\n\tif b {\n\t\tc()\n  \t}\n}", ""}, []string{"func a() {\n  if b {\n    c()\n    }\n}", ""}},
		{[]string{strings.Repeat("\t", 16) + "a"}, []string{strings.Repeat(" ", 32) + "a"}},
		{[]string{strings.Repeat("\t", 18) + "a"}, []string{strings.Repeat(" ", 32) + `\u{0009}\u{0009}a`}},
		{[]string{"a\tb\t"}, []string{`a\u{0009}b\u{0009}`}},
		{[]string{"\u202e\ta"}, []string{`\u{202E}\u{0009}a`}},
		// a preview is exact: no joiner stays
		{[]string{"\u0645\u06cc\u200c\u0631"}, []string{"\u0645\u06cc\\u{200C}\u0631"}},
		{[]string{"a\r\nb"}, []string{"a\\u{000D}\nb"}},
		{[]string{"a" + strings.Repeat("\n", 300) + "b"}, []string{"a\n\n\n" + strings.Repeat(`\u{000A}`, 297) + "b"}},
		{[]string{"a\n\t\n\t\n\t\nb"}, []string{"a\n  \n  \n  \\u{000A}b"}},
		// tabs or spaces is all that tells these apart
		{[]string{"all:\n\tgo test", "all:\n  go test"}, []string{"all:\n\\u{0009}go test", "all:\n\\u{0020}\\u{0020}go test"}},
		{[]string{"a\n", "a"}, []string{"a\n", "a"}},
		{[]string{"a\nb", "a b"}, []string{"a\nb", "a b"}},
	} {
		if shown := ApprovalUntrustedPreviews(test.texts); !slices.Equal(shown, test.shown) {
			t.Errorf("%+q are shown as %+q, not %+q", test.texts, shown, test.shown)
		}
	}
}

// A text made of joiners alone is no slower by its length than another one.
func BenchmarkApprovalUntrustedProse(b *testing.B) {
	text := strings.Repeat("\u0645\u06cc\u200c\u062e", 4096) + strings.Repeat("a\u200c", 4096)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		ApprovalUntrustedProse(text)
	}
}
