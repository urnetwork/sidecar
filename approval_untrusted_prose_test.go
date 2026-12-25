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
		{text: "Push it to main?\nIt can't be undone.", shown: "Push it to main?\nIt can't be undone."},
		{text: "", shown: ""},
		// Persian, "I want to" and "I go to the houses": the joiner is part of the spelling
		{text: "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", shown: "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"},
		{text: "\u062e\u0627\u0646\u0647\u200c\u0647\u0627 \u0645\u06cc\u200c\u0631\u0648\u0645", shown: "\u062e\u0627\u0646\u0647\u200c\u0647\u0627 \u0645\u06cc\u200c\u0631\u0648\u0645"},
		// Hindi and Sinhala: after a virama
		{text: "\u0915\u094d\u200d\u0937", shown: "\u0915\u094d\u200d\u0937"},
		{text: "\u0930\u093e\u091c\u094d\u200c\u092f", shown: "\u0930\u093e\u091c\u094d\u200c\u092f"},
		{text: "\u0dc1\u0dca\u200d\u0dbb\u0dd3", shown: "\u0dc1\u0dca\u200d\u0dbb\u0dd3"},
		// Malayalam: at the end of the word
		{text: "\u0d05\u0d35\u0d28\u0d4d\u200d", shown: "\u0d05\u0d35\u0d28\u0d4d\u200d"},
		// emoji: a programmer, a family, a burning heart, a skin tone, a keycap, a sign
		{text: "\U0001f469\u200d\U0001f4bb", shown: "\U0001f469\u200d\U0001f4bb"},
		{text: "\U0001f468\u200d\U0001f469\u200d\U0001f467", shown: "\U0001f468\u200d\U0001f469\u200d\U0001f467"},
		{text: "\u2764\ufe0f\u200d\U0001f525", shown: "\u2764\ufe0f\u200d\U0001f525"},
		{text: "\U0001f469\U0001f3fd\u200d\U0001f680", shown: "\U0001f469\U0001f3fd\u200d\U0001f680"},
		{text: "1\ufe0f\u20e3 \u00a9\ufe0f", shown: "1\ufe0f\u20e3 \u00a9\ufe0f"},

		// never where nothing needs them
		{text: "pay\u200cpal", shown: `pay\u{200C}pal`},
		{text: "pay\u200dpal", shown: `pay\u{200D}pal`},
		{text: "\u0440\u0430\u200c\u0443", shown: "\u0440\u0430\\u{200C}\u0443"},
		{text: "\u03b1\u200c\u03b2", shown: "\u03b1\\u{200C}\u03b2"},
		{text: "1\u200c0", shown: `1\u{200C}0`},
		{text: "1\ufe0f0", shown: `1\u{FE0F}0`},
		{text: "yes\ufe0f", shown: `yes\u{FE0F}`},
		{text: "\u200cyes", shown: `\u{200C}yes`},
		{text: "\u0645\u06cc\u200cpal", shown: "\u0645\u06cc\\u{200C}pal"},
		{text: "\u0645\u06cc\u200c", shown: "\u0645\u06cc\\u{200C}"},
		{text: "\u0915\u094d\u200dpal", shown: "\u0915\u094d\\u{200D}pal"},
		{text: "\u0915\u094d\u200c\u0645", shown: "\u0915\u094d\\u{200C}\u0645"},
		{text: "\u0645\u06cc\u200c\u200c\u062e", shown: "\u0645\u06cc\\u{200C}\\u{200C}\u062e"},
		{text: "\u2764\ufe0f\ufe0f", shown: "\u2764\ufe0f\\u{FE0F}"},
		{text: "\U0001f469\u200d", shown: "\U0001f469\\u{200D}"},
		{text: "\U0001f469\u200dx", shown: "\U0001f469\\u{200D}x"},
		{text: "\u845b\U000e0100", shown: "\u845b\\u{E0100}"},
		// and all others as the full rule has them
		{text: "a\u202eb\u200bc\u00add", shown: `a\u{202E}b\u{200B}c\u{00AD}d`},
		{text: "a\tb\r\nc", shown: "a\\u{0009}b\\u{000D}\nc"},
		{text: "a\u2028b\u3164c\xff", shown: `a\u{2028}b\u{3164}c\x{FF}`},
		{text: `C:\new \u{202E}`, shown: `C:\\new \\u{202E}`},
		// two empty lines stay, and no further one, of spaces neither
		{text: "a\n\n\nb\n\n\nc", shown: "a\n\n\nb\n\n\nc"},
		{text: "a\n\n\n\nb", shown: "a\n\n\n\\u{000A}b"},
		{text: "a\n \n\u00a0\n\u2800\n\nb", shown: "a\n \n\u00a0\n\u2800\\u{000A}\\u{000A}b"},
		{text: "\n\n\n\nb", shown: "\n\n\\u{000A}\\u{000A}b"},
		{text: "yes" + strings.Repeat("\n", 300) + "and delete it", shown: "yes\n\n\n" + strings.Repeat(`\u{000A}`, 297) + "and delete it"},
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
		{texts: []string{joined, "Stop"}, shown: []string{joined, "Stop"}},
		{texts: []string{joined, apart, "Stop"}, shown: []string{"\u0645\u06cc\\u{200C}\u0631\u0648\u0645", apart, "Stop"}},
		{texts: []string{"\u2764\ufe0f", "\u2764"}, shown: []string{"\u2764\\u{FE0F}", "\u2764"}},
		{texts: []string{"Yes", "Yes\u200b"}, shown: []string{"Yes", `Yes\u{200B}`}},
		{texts: []string{"Yes\nand delete it", "No"}, shown: []string{`Yes\u{000A}and delete it`, "No"}},
		// apart by their spaces alone
		{texts: []string{"Yes", "Yes ", "Yes\t"}, shown: []string{"Yes", `Yes\u{0020}`, `Yes\u{0009}`}},
		{texts: []string{"to a b", "to a  b", "to a\u00a0b"}, shown: []string{"to a b", `to a \u{0020}b`, `to a\u{00A0}b`}},
		{texts: []string{"ab", "a b"}, shown: []string{"ab", "a b"}},
		// the same twice has nothing to tell apart
		{texts: []string{joined, joined}, shown: []string{joined, joined}},
		{texts: nil, shown: []string{}},
	} {
		if shown := ApprovalUntrustedChoices(test.texts); !slices.Equal(shown, test.shown) {
			t.Errorf("%+q are shown as %+q, not %+q", test.texts, shown, test.shown)
		}
	}
}

// Code beside an answer keeps its indentation, and no tab can push its text out of sight.
func TestApprovalUntrustedPreviews(t *testing.T) {
	for _, test := range []struct{ texts, shown []string }{
		{texts: []string{"func a() {\n\tif b {\n\t\tc()\n  \t}\n}", ""}, shown: []string{"func a() {\n  if b {\n    c()\n    }\n}", ""}},
		{texts: []string{strings.Repeat("\t", 16) + "a"}, shown: []string{strings.Repeat(" ", 32) + "a"}},
		{texts: []string{strings.Repeat("\t", 18) + "a"}, shown: []string{strings.Repeat(" ", 32) + `\u{0009}\u{0009}a`}},
		{texts: []string{"a\tb\t"}, shown: []string{`a\u{0009}b\u{0009}`}},
		{texts: []string{"\u202e\ta"}, shown: []string{`\u{202E}\u{0009}a`}},
		// a preview is exact: no joiner stays
		{texts: []string{"\u0645\u06cc\u200c\u0631"}, shown: []string{"\u0645\u06cc\\u{200C}\u0631"}},
		{texts: []string{"a\r\nb"}, shown: []string{"a\\u{000D}\nb"}},
		{texts: []string{"a" + strings.Repeat("\n", 300) + "b"}, shown: []string{"a\n\n\n" + strings.Repeat(`\u{000A}`, 297) + "b"}},
		{texts: []string{"a\n\t\n\t\n\t\nb"}, shown: []string{"a\n  \n  \n  \\u{000A}b"}},
		// tabs or spaces is all that tells these apart
		{texts: []string{"all:\n\tgo test", "all:\n  go test"}, shown: []string{"all:\n\\u{0009}go test", "all:\n\\u{0020}\\u{0020}go test"}},
		{texts: []string{"a\n", "a"}, shown: []string{"a\n", "a"}},
		{texts: []string{"a\nb", "a b"}, shown: []string{"a\nb", "a b"}},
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
