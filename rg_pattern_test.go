//go:build !ios_extension

// Synthetic source witnesses for lowering, matching, and diagnostic boundaries.
// Pipe-verified expectations identify the ripgrep release at the test.

package sidecar

import (
	"context"
	"errors"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

// Compiles through the parser's typed M11 argument path.
func rgTestCompilePatterns(t *testing.T, argv ...string) *rgCompiledPatterns {
	t.Helper()
	args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
	if err != nil || args == nil || display != rgArgsDisplayNone {
		t.Fatalf("rg %q: parse got args %+v, display %v, error %v", argv, args, display, err)
	}
	compiled, err := rgCompilePatterns(t.Context(), args, defaultRgPatternSettings())
	if err != nil {
		t.Fatalf("rg %q: compile: %v", argv, err)
	}
	return compiled
}

// Collects the selected line and match records from a small synthetic file.
func rgTestPatternHits(t *testing.T, compiled *rgCompiledPatterns, text string) []rgPatternHit {
	t.Helper()
	var hits []rgPatternHit
	err := compiled.scan(t.Context(), []byte(text), func(hit rgPatternHit) bool {
		hits = append(hits, hit)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

// Records the original bytes of the matches. The empty strings are meaningful.
func rgTestMatchedText(text string, hits []rgPatternHit) []string {
	var matched []string
	for _, hit := range hits {
		if hit.HasMatch {
			matched = append(matched, text[hit.Match.Start:hit.Match.End])
		}
	}
	return matched
}

// Alternatives and repeated -e operands preserve their left-to-right priority.
func TestRgPatternAlternativePriority(t *testing.T) {
	text := "aa\naa\n"
	cases := []struct {
		argv []string
		want []string
	}{
		{argv: []string{"-o", "(a|aa)"}, want: []string{"a", "a", "a", "a"}},
		{argv: []string{"-o", "(aa|a)"}, want: []string{"aa", "aa"}},
		{argv: []string{"-oe", "a", "-e", "aa"}, want: []string{"a", "a", "a", "a"}},
		{argv: []string{"-oe", "aa", "-e", "a"}, want: []string{"aa", "aa"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.argv...), text)
		if got := rgTestMatchedText(text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("rg %q matched %q, want %q", cell.argv, got, cell.want)
		}
	}
}

// Greedy and lazy branches can both survive a shorter provisional match.
func TestRgPatternQuantifiers(t *testing.T) {
	cases := []struct {
		pattern string
		text    string
		want    []string
	}{
		{pattern: "a.*b", text: "ab ab\n", want: []string{"ab ab"}},
		{pattern: "a.*?b", text: "ab ab\n", want: []string{"ab", "ab"}},
		{pattern: "(?U)a.*b", text: "ab ab\n", want: []string{"ab", "ab"}},
		{pattern: "(ab){2,3}", text: "abababab\n", want: []string{"ababab"}},
		{pattern: "(ab){2,}", text: "abababab\n", want: []string{"abababab"}},
		{pattern: "(?:a|aab){0,2}?(?:b|c)", text: "aabc\n", want: []string{"aab", "c"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.pattern), cell.text)
		if got := rgTestMatchedText(cell.text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("%q on %q matched %q, want %q", cell.pattern, cell.text, got, cell.want)
		}
	}
}

// Smart case looks for literals, and a byte scope folds only ASCII.
func TestRgPatternLiteralAndCaseScopes(t *testing.T) {
	cases := []struct {
		argv []string
		text string
		want []string
	}{
		{argv: []string{"-Fi", "a[+]"}, text: "A[+] a[+] AAAAA\n", want: []string{"A[+]", "a[+]"}},
		{argv: []string{"-S", "word"}, text: "WORD\nword\nWord\n", want: []string{"WORD", "word", "Word"}},
		{argv: []string{"-S", "WORD"}, text: "WORD\nword\nWord\n", want: []string{"WORD"}},
		{argv: []string{"-S", "\\p{Lu}+"}, text: "aBcD\n", want: []string{"B", "D"}},
		{argv: []string{"-i", "K"}, text: "Kk\u212a\n", want: []string{"K", "k", "\u212a"}},
		{argv: []string{"-i", "(?-u:K)"}, text: "Kk\u212a\n", want: []string{"K", "k"}},
		{argv: []string{"-i", "(?-i:Upper)lower"}, text: "UpperLOWER upperlower\n", want: []string{"UpperLOWER"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.argv...), cell.text)
		if got := rgTestMatchedText(cell.text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("rg %q matched %q, want %q", cell.argv, got, cell.want)
		}
	}
}

// Class range, union, difference, intersection, and symmetric difference retain their precedence.
func TestRgPatternNestedClassAlgebra(t *testing.T) {
	cases := []struct {
		pattern string
		text    string
		want    []string
	}{
		{pattern: "[[a-z]--[aeiou]&&[b-f]~~[d]]+", text: "abcdef\n", want: []string{"bc", "f"}},
		{pattern: "[[a-c]~~[c-e]]+", text: "abcdef\n", want: []string{"ab", "de"}},
		{pattern: "[^[[a-z]--[aeiou]]]+", text: "abcde\n", want: []string{"a", "e"}},
		{pattern: "[[:alpha:]&&[^A-Z]]+", text: "AbZc\u03b1\n", want: []string{"b", "c"}},
		{pattern: "[[a]&&[b]]", text: "ab\n"},
		{pattern: "[]]+", text: "a]]b\n", want: []string{"]]"}},
		{pattern: "[^]]+", text: "ab]cd\n", want: []string{"ab", "cd"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.pattern), cell.text)
		if got := rgTestMatchedText(cell.text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("%q on %q matched %q, want %q", cell.pattern, cell.text, got, cell.want)
		}
	}
}

// Unicode property aliases and extended mode preserve the actual matched bytes.
func TestRgPatternUnicodePropertiesAndEscapes(t *testing.T) {
	cases := []struct {
		pattern string
		text    string
		want    []string
	}{
		{pattern: "(?x) a [ b \\# ] # skip the comment\n (?-x: ) \\u{03B1}", text: "ab \u03b1 a# \u03b1\n", want: []string{"ab \u03b1", "a# \u03b1"}},
		{pattern: "\\u03B1\\U000003B2\\x{03B3}", text: "\u03b1\u03b2\u03b3\n", want: []string{"\u03b1\u03b2\u03b3"}},
		{pattern: "\\p{General_Category = decimal-number}+", text: "3\u0661 text\n", want: []string{"3\u0661"}},
		{pattern: "\\p{sc:Grek}+\\p{Script=Han}+", text: "a \u03b1\u03b2\u4e00\u4e8c b\n", want: []string{"\u03b1\u03b2\u4e00\u4e8c"}},
		{pattern: "\\d\\s\\w+", text: "\u0661\u00a0a\u0301\u200d\u203f\n", want: []string{"\u0661\u00a0a\u0301\u200d\u203f"}},
		{pattern: "(?<name>\\p{Letter}+)", text: "\u03b1\u03b2 12\n", want: []string{"\u03b1\u03b2"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.pattern), cell.text)
		if got := rgTestMatchedText(cell.text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("%q on %q matched %q, want %q", cell.pattern, cell.text, got, cell.want)
		}
	}
}

// Named property aliases follow the reference grammar. Membership uses
// Unicode 17, including the last case's newly assigned Han character.
func TestRgPatternNamedUnicodeProperties(t *testing.T) {
	cases := []struct {
		pattern string
		text    string
		want    []string
	}{
		{pattern: "\\p{Emoji}+", text: "\U0001f600A\U0001f389\n", want: []string{"\U0001f600", "\U0001f389"}},
		{pattern: "\\p{Emoji_Modifier}", text: "\U0001f44d\U0001f3fd\n", want: []string{"\U0001f3fd"}},
		{pattern: "\\p{scx=Hira}+", text: "\u3042\u30fcA\n", want: []string{"\u3042\u30fc"}},
		{pattern: "\\p{Script_Extensions:Zyyy}+", text: "\u30fc0\n", want: []string{"0"}},
		{pattern: "\\p{sc=Hira}+", text: "\u3042\u30fcA\n", want: []string{"\u3042"}},
		{pattern: "\\P{scx!=Kana}+", text: "\u3042\u30fc\u30ab\n", want: []string{"\u30fc\u30ab"}},
		{pattern: "\\p{sc!=Latn}+", text: "A\u03b1\n", want: []string{"\u03b1"}},
		{pattern: "\\p{Age=2.0}+", text: "A\u20ac\n", want: []string{"A"}},
		{pattern: "\\p{Age=V2_1}+", text: "A\u20ac\n", want: []string{"A\u20ac"}},
		{pattern: "\\p{gcb=Extend}+", text: "A\u0301\n", want: []string{"\u0301"}},
		{pattern: "\\p{WB=ALetter}+", text: "A1\n", want: []string{"A"}},
		{pattern: "\\p{SB=STerm}+", text: "A!?\n", want: []string{"!?"}},
		{pattern: "\\p{cf}", text: "A\u200d\n", want: []string{"\u200d"}},
		{pattern: "\\p{sc}", text: "A$\n", want: []string{"$"}},
		{pattern: "\\p{lc}+", text: "A\u03b11\n", want: []string{"A\u03b1"}},
		{pattern: "\\p{is Gr-e_ek}+", text: "A\u03b1\u03b2\n", want: []string{"\u03b1\u03b2"}},
		{pattern: "\\p{g\u00e9c:Lu}", text: "Aa\n", want: []string{"A"}},
		{pattern: "(?x)\\p{ sc # note\n = Latn}+", text: "\u03b1Ab\n", want: []string{"Ab"}},
		{pattern: "\\p{Han}+", text: "A\U000323b0\n", want: []string{"\U000323b0"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.pattern), cell.text)
		if got := rgTestMatchedText(cell.text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("%q on %q matched %q, want %q", cell.pattern, cell.text, got, cell.want)
		}
	}
}

// Braced scalars keep their Unicode width inside an ASCII scope.
func TestRgPatternBracedScalarInByteScope(t *testing.T) {
	text := "x\u03b1\n"
	hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "(?-u:\\x{3B1})"), text)
	if len(hits) != 1 || hits[0].Match != (rgPatternSpan{Start: 1, End: 3}) {
		t.Fatalf("braced scalar returned %+v", hits)
	}
}

// Escaped ASCII punctuation is literal both in the expression and inside a class.
func TestRgPatternEscapedAsciiPunctuation(t *testing.T) {
	text := "x/%y\n"
	for _, pattern := range []string{"\\/\\%", "[\\/\\%]+"} {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, pattern), text)
		if got := rgTestMatchedText(text, hits); !slices.Equal(got, []string{"/%"}) {
			t.Errorf("%q matched %q, want %q", pattern, got, "/%")
		}
	}
}

// Boundaries use Unicode word properties and distinguish directional and half forms.
func TestRgPatternWordBoundaries(t *testing.T) {
	cases := []struct {
		argv []string
		text string
		want []string
	}{
		{argv: []string{"\\b\\p{Greek}+\\b"}, text: "!\u03b1\u03b2?x\u03b1\n", want: []string{"\u03b1\u03b2"}},
		{argv: []string{"\\b{start}\\p{Greek}+\\b{end}"}, text: "!\u03b1\u03b2?x\u03b1\n", want: []string{"\u03b1\u03b2"}},
		{argv: []string{"\\<\\p{Greek}+\\>"}, text: "!\u03b1\u03b2?x\u03b1\n", want: []string{"\u03b1\u03b2"}},
		{argv: []string{"a\\B\\pM"}, text: "a\u0301 a \u0301\n", want: []string{"a\u0301"}},
		{argv: []string{"-w", "@"}, text: "x@\n@\n@x\n", want: []string{"@"}},
		{argv: []string{"\\b{start-half}@\\b{end-half}"}, text: "x@\n@\n@x\n", want: []string{"@"}},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.argv...), cell.text)
		if got := rgTestMatchedText(cell.text, hits); !slices.Equal(got, cell.want) {
			t.Errorf("rg %q matched %q, want %q", cell.argv, got, cell.want)
		}
	}
}

// UTF-8 scalar instructions reject malformed bytes while byte instructions and
// ASCII boundary assertions retain their original byte positions.
func TestRgPatternByteAndScalarInput(t *testing.T) {
	text := "\xffx\ufffd\n"
	scalar := rgTestPatternHits(t, rgTestCompilePatterns(t, "."), text)
	if len(scalar) != 2 || scalar[0].Match != (rgPatternSpan{Start: 1, End: 2}) ||
		scalar[1].Match != (rgPatternSpan{Start: 2, End: 5}) {
		t.Errorf("scalar matcher returned %+v", scalar)
	}
	byteHits := rgTestPatternHits(t, rgTestCompilePatterns(t, "(?-u:.)"), text)
	if len(byteHits) != 5 || byteHits[0].Match != (rgPatternSpan{Start: 0, End: 1}) ||
		byteHits[4].Match != (rgPatternSpan{Start: 4, End: 5}) {
		t.Errorf("byte matcher returned %+v", byteHits)
	}
	inside := rgTestPatternHits(t, rgTestCompilePatterns(t, "(?-u:\\B)"), "a\u00e9a\n")
	if len(inside) != 1 || inside[0].Match != (rgPatternSpan{Start: 2, End: 2}) {
		t.Errorf("ASCII boundary matcher returned %+v", inside)
	}
}

// The ripgrep 15.2.0 pipe fixture counts three matches on C3 A9 0A,
// reporting the same zero-width JSON spans for all four patterns. The -o
// stream contains one LF per match.
func TestRgPatternPipeEmptyMatches(t *testing.T) {
	const text = "\xc3\xa9\n"
	line := rgPatternSpan{Start: 0, End: 3}
	want := []rgPatternHit{
		{LineNumber: 1, Text: line, Match: rgPatternSpan{Start: 0, End: 0}, HasMatch: true, StartsSelection: true},
		{LineNumber: 1, Text: line, Match: rgPatternSpan{Start: 1, End: 1}, HasMatch: true},
		{LineNumber: 1, Text: line, Match: rgPatternSpan{Start: 2, End: 2}, HasMatch: true},
	}
	for _, pattern := range []string{"a*", "a*|(?-u:a){0}", "a*|(?-u:\\B)", "a*|(?-u:.)"} {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "-o", pattern, "-"), text)
		if !slices.Equal(hits, want) {
			t.Errorf("%q matched %+v, want %+v", pattern, hits, want)
		}
	}
}

// Raw match spans and selected lines do not conflate empty matches or CRLF.
func TestRgPatternPhysicalLines(t *testing.T) {
	hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "^$"), "\nword\n\nlast")
	want := []rgPatternHit{
		{LineNumber: 1, Text: rgPatternSpan{Start: 0, End: 1}, Match: rgPatternSpan{Start: 0, End: 0}, HasMatch: true, StartsSelection: true},
		{LineNumber: 3, Text: rgPatternSpan{Start: 6, End: 7}, Match: rgPatternSpan{Start: 6, End: 6}, HasMatch: true, StartsSelection: true},
	}
	if !slices.Equal(hits, want) {
		t.Errorf("empty line hits %+v, want %+v", hits, want)
	}
	if empty := rgTestPatternHits(t, rgTestCompilePatterns(t, "^$"), ""); len(empty) != 0 {
		t.Errorf("empty file produced %+v", empty)
	}

	crlf := "alpha\r\nbeta\r\n"
	hits = rgTestPatternHits(t, rgTestCompilePatterns(t, "(?mR)^beta$"), crlf)
	want = []rgPatternHit{
		{LineNumber: 2, Text: rgPatternSpan{Start: 7, End: 13}, Match: rgPatternSpan{Start: 7, End: 11}, HasMatch: true, StartsSelection: true},
	}
	if !slices.Equal(hits, want) {
		t.Errorf("CRLF hit %+v, want %+v", hits, want)
	}
	if plain := rgTestPatternHits(t, rgTestCompilePatterns(t, "^beta$"), crlf); len(plain) != 0 {
		t.Errorf("plain LF mode matched before the CR: %+v", plain)
	}
}

// Lines with multiple matches count once. Inversion selects line text without fabricating matches.
func TestRgPatternLineLimitAndInversion(t *testing.T) {
	text := "needle needle\nempty\nneedle\nother"
	hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "-m1", "needle"), text)
	if len(hits) != 2 || hits[0].LineNumber != 1 || hits[1].LineNumber != 1 ||
		!hits[0].StartsSelection || hits[1].StartsSelection {
		t.Errorf("one-line max count returned %+v", hits)
	}
	hits = rgTestPatternHits(t, rgTestCompilePatterns(t, "-vm1", "needle"), text)
	want := []rgPatternHit{{LineNumber: 2, Text: rgPatternSpan{Start: 14, End: 20}, StartsSelection: true}}
	if !slices.Equal(hits, want) {
		t.Errorf("inverted max count returned %+v, want %+v", hits, want)
	}
	if zero := rgTestPatternHits(t, rgTestCompilePatterns(t, "-m0", "needle"), text); len(zero) != 0 {
		t.Errorf("zero max count returned %+v", zero)
	}
}

// A multiline span counts once and inversion visits only the lines outside it.
func TestRgPatternMultilineSelection(t *testing.T) {
	text := "a\nb\nc\na\nb\n"
	hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "-Um1", "a\\nb"), text)
	want := []rgPatternHit{
		{LineNumber: 1, Text: rgPatternSpan{Start: 0, End: 4}, Match: rgPatternSpan{Start: 0, End: 3}, HasMatch: true, StartsSelection: true},
	}
	if !slices.Equal(hits, want) {
		t.Errorf("multiline max count returned %+v, want %+v", hits, want)
	}
	hits = rgTestPatternHits(t, rgTestCompilePatterns(t, "-Uv", "a\\nb"), text)
	want = []rgPatternHit{{LineNumber: 3, Text: rgPatternSpan{Start: 4, End: 6}, StartsSelection: true}}
	if !slices.Equal(hits, want) {
		t.Errorf("multiline inversion returned %+v, want %+v", hits, want)
	}
	hits = rgTestPatternHits(t, rgTestCompilePatterns(t, "-Uvm1", "a\\nb"), "first\na\nb\n")
	want = []rgPatternHit{{LineNumber: 1, Text: rgPatternSpan{Start: 0, End: 6}, StartsSelection: true}}
	if !slices.Equal(hits, want) {
		t.Errorf("inverted multiline max count returned %+v, want %+v", hits, want)
	}
}

// Ripgrep 15.2.0 charges the overlapping match before coalescing its lines.
// The first admitted match selects one line, while the second extends the
// same selection to the next line.
func TestRgPatternTrueMultilineMatchLimit(t *testing.T) {
	const text = "x a\nb\n"
	const pattern = "x|a\nb"
	all := []rgPatternHit{
		{LineNumber: 1, Text: rgPatternSpan{Start: 0, End: 4}, Match: rgPatternSpan{Start: 0, End: 1}, HasMatch: true, StartsSelection: true},
		{LineNumber: 1, Text: rgPatternSpan{Start: 0, End: 6}, Match: rgPatternSpan{Start: 2, End: 5}, HasMatch: true},
	}
	cases := []struct {
		flags    string
		hitCount int
	}{
		{flags: "-Unm0", hitCount: 0},
		{flags: "-Unm1", hitCount: 1},
		{flags: "-Unm2", hitCount: 2},
		{flags: "-Unom1", hitCount: 1},
		{flags: "-Unom2", hitCount: 2},
		{flags: "-Un", hitCount: 2},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.flags, pattern, "input"), text)
		if want := all[:cell.hitCount]; !slices.Equal(hits, want) {
			t.Errorf("%s returned %+v, want %+v", cell.flags, hits, want)
		}
	}
}

// Each fresh multiline lookup can match an empty span against the end
// of the same line. Ripgrep 15.2.0 charges that span as a separate lookup.
func TestRgPatternTrueMultilineAdjacentEmptyQuota(t *testing.T) {
	const text = "a\nb\n"
	const pattern = "a|$|b"
	firstLine := rgPatternSpan{Start: 0, End: 2}
	secondLine := rgPatternSpan{Start: 2, End: 4}
	all := []rgPatternHit{
		{LineNumber: 1, Text: firstLine, Match: rgPatternSpan{Start: 0, End: 1}, HasMatch: true, StartsSelection: true},
		{LineNumber: 1, Text: firstLine, Match: rgPatternSpan{Start: 1, End: 1}, HasMatch: true},
		{LineNumber: 2, Text: secondLine, Match: rgPatternSpan{Start: 2, End: 3}, HasMatch: true, StartsSelection: true},
		{LineNumber: 2, Text: secondLine, Match: rgPatternSpan{Start: 3, End: 3}, HasMatch: true},
	}
	cases := []struct {
		flag    string
		hits    []rgPatternHit
		limited bool
	}{
		{flag: "-Unm1", hits: all[:1], limited: true},
		{flag: "-Unm2", hits: all[:2], limited: true},
		{flag: "-Unm3", hits: all[:3], limited: true},
		{flag: "-Unm4", hits: all, limited: true},
		{flag: "-Unm5", hits: all},
		{flag: "-nm2", hits: []rgPatternHit{all[0], all[2]}, limited: true},
	}
	for _, c := range cases {
		compiled := rgTestCompilePatterns(t, c.flag, pattern, "input")
		var hits []rgPatternHit
		limited, err := compiled.scanWithProgress(t.Context(), []byte(text), func(hit rgPatternHit) bool {
			hits = append(hits, hit)
			return true
		}, nil)
		if err != nil || limited != c.limited || !slices.Equal(hits, c.hits) {
			t.Errorf("%s got (%+v, %v, %v), want (%+v, %v, nil)", c.flag, hits, limited, err, c.hits, c.limited)
		}
	}
}

// The raw search re-bases text anchors each time it advances the suffix,
// while the reported spans keep their absolute file coordinates.
func TestRgPatternTrueMultilineSuffixAnchor(t *testing.T) {
	const text = "xa\n"
	const pattern = "x|\\Aa"
	line := rgPatternSpan{Start: 0, End: 3}
	want := []rgPatternHit{
		{LineNumber: 1, Text: line, Match: rgPatternSpan{Start: 0, End: 1}, HasMatch: true, StartsSelection: true},
		{LineNumber: 1, Text: line, Match: rgPatternSpan{Start: 1, End: 2}, HasMatch: true},
	}
	if hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "-Unm2", pattern, "input"), text); !slices.Equal(hits, want) {
		t.Errorf("restarted search returned %+v, want %+v", hits, want)
	}
	if hits := rgTestPatternHits(t, rgTestCompilePatterns(t, "-nm2", pattern, "input"), text); !slices.Equal(hits, want[:1]) {
		t.Errorf("line search returned %+v, want %+v", hits, want[:1])
	}
}

// Inverted multiline search charges a positive lookup, skips that match's
// physical lines, and selects complete gaps between successive lookups.
func TestRgPatternTrueMultilineInvertedRawQuota(t *testing.T) {
	const text = "one\ntwo\nx\npre a\nb\n"
	const pattern = "x|a\nb"
	hits := []rgPatternHit{
		{LineNumber: 1, Text: rgPatternSpan{Start: 0, End: 4}, StartsSelection: true},
		{LineNumber: 2, Text: rgPatternSpan{Start: 4, End: 8}, StartsSelection: true},
		{LineNumber: 4, Text: rgPatternSpan{Start: 10, End: 16}, StartsSelection: true},
		{LineNumber: 5, Text: rgPatternSpan{Start: 16, End: 18}, StartsSelection: true},
	}
	cases := []struct {
		flags       string
		text        string
		hits        []rgPatternHit
		nonselected []uint64
		limited     bool
	}{
		{flags: "-Uvm1", text: text, hits: hits, nonselected: []uint64{3}, limited: true},
		{flags: "-Uvm2", text: text, hits: hits[:2], nonselected: []uint64{3, 4, 5}, limited: true},
		{flags: "-Uv", text: text, hits: hits[:2], nonselected: []uint64{3, 4, 5}},
		{
			flags: "-Uvm2", text: "x a\nb\nlast", nonselected: []uint64{1},
			hits: []rgPatternHit{
				{LineNumber: 2, Text: rgPatternSpan{Start: 4, End: 6}, StartsSelection: true},
				{LineNumber: 3, Text: rgPatternSpan{Start: 6, End: 10}, StartsSelection: true},
			},
		},
	}
	for _, c := range cases {
		compiled := rgTestCompilePatterns(t, c.flags, pattern, "input")
		var gotHits []rgPatternHit
		var nonselectedNumbers []uint64
		limited, err := compiled.scanWithProgress(t.Context(), []byte(c.text), func(hit rgPatternHit) bool {
			gotHits = append(gotHits, hit)
			return true
		}, func(line rgPatternLine) bool {
			nonselectedNumbers = append(nonselectedNumbers, line.number)
			return true
		})
		if err != nil || limited != c.limited || !slices.Equal(gotHits, c.hits) || !slices.Equal(nonselectedNumbers, c.nonselected) {
			t.Errorf("%s on %q got (%+v, %v, %v, %v), want (%+v, %v, %v, nil)",
				c.flags, c.text, gotHits, nonselectedNumbers, limited, err, c.hits, c.nonselected, c.limited)
		}
	}
}

// -U keeps one quota unit per selected line when the regex can rule out
// LF. The strategy still depends on the expression when its LF branch
// never matches the file.
func TestRgPatternMultilineFlagLimitStrategy(t *testing.T) {
	const text = "x x\nx\n"
	firstLine := rgPatternSpan{Start: 0, End: 4}
	all := []rgPatternHit{
		{LineNumber: 1, Text: firstLine, Match: rgPatternSpan{Start: 0, End: 1}, HasMatch: true, StartsSelection: true},
		{LineNumber: 1, Text: firstLine, Match: rgPatternSpan{Start: 2, End: 3}, HasMatch: true},
	}
	cases := []struct {
		flags    string
		pattern  string
		hitCount int
	}{
		{flags: "-m1", pattern: "x|^z", hitCount: 2},
		{flags: "-Um1", pattern: "x", hitCount: 2},
		{flags: "-Um1", pattern: "x|z.b", hitCount: 2},
		{flags: "-Um1", pattern: "x|z\\nb", hitCount: 1},
		{flags: "-Um1", pattern: "x|z(?-u:[\\n])b", hitCount: 1},
		{flags: "-Um1", pattern: "x|z(?s:.)b", hitCount: 1},
		{flags: "-Um1", pattern: "x|^z", hitCount: 1},
		{flags: "-Um1", pattern: "x|\\Az", hitCount: 1},
	}
	for _, cell := range cases {
		hits := rgTestPatternHits(t, rgTestCompilePatterns(t, cell.flags, cell.pattern, "input"), text)
		if want := all[:cell.hitCount]; !slices.Equal(hits, want) {
			t.Errorf("%s %q returned %+v, want %+v", cell.flags, cell.pattern, hits, want)
		}
	}
}

// Syntax and unsupported data produce typed errors with the original argument position.
func TestRgPatternRefusals(t *testing.T) {
	cases := []struct {
		pattern string
		kind    rgPatternErrorKind
		offset  int
		message string
	}{
		{pattern: "(", kind: rgPatternSyntaxError, message: "unclosed group"},
		{pattern: "(?=a)", kind: rgPatternSyntaxError, message: "look-around"},
		{pattern: "a\\1", kind: rgPatternSyntaxError, offset: 1, message: "backreferences"},
		{pattern: "\u03b1\\q", kind: rgPatternSyntaxError, offset: 2, message: "unrecognized escape"},
		{pattern: "\\u{D800}", kind: rgPatternSyntaxError, offset: 3, message: "Unicode scalar value"},
		{pattern: "a\\nb", kind: rgPatternSyntaxError, offset: 1, message: "not allowed in a regex"},
		{pattern: "(?-u:\\xFF)", kind: rgPatternUnsupportedByte, offset: 5, message: "\\xFF"},
		{pattern: "\\p{NotAProperty=Whatever}", kind: rgPatternSyntaxError, message: rgUnicodePropertyNotFound},
		{pattern: "\\p{InCB}", kind: rgPatternSyntaxError, message: rgUnicodePropertyNotFound},
		{pattern: "\\p{^Greek}", kind: rgPatternSyntaxError, message: rgUnicodePropertyNotFound},
		{pattern: "\\p{gc=DoesNotExist}", kind: rgPatternSyntaxError, message: rgUnicodeValueNotFound},
		{pattern: "\\p{sc=Sidetic}", kind: rgPatternSyntaxError, message: rgUnicodeValueNotFound},
		{pattern: "\\p{Age=17.0}", kind: rgPatternSyntaxError, message: rgUnicodeValueNotFound},
		{pattern: "\\p{GCB=Other}", kind: rgPatternSyntaxError, message: rgUnicodeValueNotFound},
	}
	for _, cell := range cases {
		args := &rgArgs{Patterns: []string{"valid", cell.pattern}}
		result, err := rgCompilePatterns(t.Context(), args, defaultRgPatternSettings())
		var diagnostic *rgPatternError
		if result != nil || !errors.As(err, &diagnostic) || diagnostic.Kind != cell.kind ||
			diagnostic.ByteOffset != cell.offset || diagnostic.PatternIndex != 1 || diagnostic.Pattern != cell.pattern ||
			diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Error(), cell.message) {
			t.Errorf("%q got result %+v and error %v, want kind %v and %q", cell.pattern, result, err, cell.kind, cell.message)
		}
	}
}

// Repeated expansion and deep syntax fail with the configured budgets.
func TestRgPatternCompileBounds(t *testing.T) {
	settings := defaultRgPatternSettings()
	settings.MaxInstructionCount = 64
	settings.MaxNestingDepth = 3
	for _, pattern := range []string{"(a{4}){20}", "((((x))))", "(?:ab){32}"} {
		result, err := rgCompilePatterns(t.Context(), &rgArgs{Patterns: []string{pattern}}, settings)
		var diagnostic *rgPatternError
		if result != nil || !errors.As(err, &diagnostic) || diagnostic.Kind != rgPatternLimitError {
			t.Errorf("%q got result %+v and error %v", pattern, result, err)
		}
	}
}

// A sequence of locally shallow groups and quantifiers can exceed the
// complete tree's nesting budget. An erased repeat operand also reaches
// lowering, and an open repeat can add a level during Go simplification.
func TestRgPatternAggregateDepth(t *testing.T) {
	settings := defaultRgPatternSettings()
	settings.MaxNestingDepth = 3
	for _, pattern := range []string{
		"((a*?+?)+?*?)*?+?",
		"((a*?+?)+?*?)*?+?{0}",
		"a{2,}{2,}",
	} {
		args := &rgArgs{Patterns: []string{pattern}}
		if _, _, err := rgLowerPatterns(t.Context(), args, settings, false); err != nil {
			t.Fatalf("%q failed the local syntax bound before the depth check: %v", pattern, err)
		}
		compiled, err := rgCompilePatterns(t.Context(), args, settings)
		var diagnostic *rgPatternError
		if compiled != nil || !errors.As(err, &diagnostic) || diagnostic.Kind != rgPatternLimitError ||
			diagnostic.Reason != "regex nests too deeply" {
			t.Errorf("%q compiled to %+v with error %v, want a nesting limit error", pattern, compiled, err)
		}
		if _, err := rgCompilePatterns(t.Context(), args, defaultRgPatternSettings()); err != nil {
			t.Errorf("%q failed to compile with the default bound: %v", pattern, err)
		}
	}
}

// A shallow source repeat can have a wide optional suffix within the instruction limit.
func TestRgPatternWideCountWithShallowNesting(t *testing.T) {
	settings := defaultRgPatternSettings()
	settings.MaxNestingDepth = 2
	settings.MaxInstructionCount = 256
	args := &rgArgs{Patterns: []string{"a{0,80}"}}
	build, source, err := rgLowerPatterns(t.Context(), args, settings, false)
	if err != nil {
		t.Fatal(err)
	}
	machineExpression, err := build.annotateRepeats(source)
	if err != nil {
		t.Fatal(err)
	}
	var depth func(*syntax.Regexp) int
	depth = func(node *syntax.Regexp) int {
		childDepth := 0
		for _, child := range node.Sub {
			childDepth = max(childDepth, depth(child))
		}
		return childDepth + 1
	}
	if height := depth(machineExpression.Simplify()); height > settings.MaxNestingDepth {
		t.Fatalf("a wide optional repeat expanded to syntax depth %d", height)
	}

	compiled, err := rgCompilePatterns(t.Context(), args, settings)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Repeat("a", 90)
	hits := rgTestPatternHits(t, compiled, text)
	if len(hits) != 2 || hits[0].Match != (rgPatternSpan{Start: 0, End: 80}) ||
		hits[1].Match != (rgPatternSpan{Start: 80, End: 90}) {
		t.Fatalf("wide bounded repeat matched %+v", hits)
	}
	if instructions := len(compiled.program.instructions); instructions > settings.MaxInstructionCount {
		t.Errorf("compiled %d instructions with a limit of %d", instructions, settings.MaxInstructionCount)
	}
}

// A caller can stop after a bounded result, and cancellation reaches the matching loop.
func TestRgPatternStopsAtVisitorOrCancellation(t *testing.T) {
	compiled := rgTestCompilePatterns(t, "a")
	visits := 0
	text := []byte("aaaaaaa\n")
	if err := compiled.scan(t.Context(), text, func(hit rgPatternHit) bool {
		visits++
		return false
	}); err != nil || visits != 1 {
		t.Fatalf("visitor stop got %d visits and error %v", visits, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	visits = 0
	err := compiled.scan(ctx, text, func(hit rgPatternHit) bool {
		visits++
		cancel()
		return true
	})
	if visits != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled match got %d visits and error %v", visits, err)
	}
}

// A visitor that cancels can end the legacy scan deliberately or continue
// and let the search return the context error.
func TestRgPatternVisitorStopWithCancellation(t *testing.T) {
	cases := []struct {
		argv []string
		text string
	}{
		{argv: []string{"hit"}, text: "hit\n"},
		{argv: []string{"-v", "miss"}, text: "hit\n"},
		{argv: []string{"-U", "hit|\nX"}, text: "hit\n"},
	}
	for _, c := range cases {
		compiled := rgTestCompilePatterns(t, c.argv...)
		for _, keepGoing := range []bool{false, true} {
			ctx, cancel := context.WithCancel(t.Context())
			visits := 0
			err := compiled.scan(ctx, []byte(c.text), func(hit rgPatternHit) bool {
				visits++
				cancel()
				return keepGoing
			})
			cancel()
			var wantErr error
			if keepGoing {
				wantErr = context.Canceled
			}
			if !errors.Is(err, wantErr) || visits != 1 {
				t.Errorf("rg %q continued %v after cancellation: %d visits, error %v, want one visit and %v",
					c.argv, keepGoing, visits, err, wantErr)
			}
		}
	}
}

// Cancellation is observed when an inverted visitor selects the last line.
func TestRgPatternInvertedFinalHitCancellation(t *testing.T) {
	compiled := rgTestCompilePatterns(t, "-v", "needle")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	visits := 0
	err := compiled.scan(ctx, []byte("other\n"), func(hit rgPatternHit) bool {
		visits++
		cancel()
		return true
	})
	if visits != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled inverted match got %d visits and error %v", visits, err)
	}
}

// Cancels at a deterministic machine checkpoint if the scan enters the tail.
type rgTestPatternScanContext struct {
	context.Context
	cancel     context.CancelFunc
	checksLeft int
}

// The search loop checks the context as it advances through input.
func (self *rgTestPatternScanContext) Err() error {
	self.checksLeft--
	if self.checksLeft == 0 {
		self.cancel()
	}
	return self.Context.Err()
}

// A visitor can stop at a settled line before the remaining primary search.
func TestRgPatternProgressStopsBeforeTail(t *testing.T) {
	const prefix = "hit\ncontext\n"
	text := []byte(prefix + strings.Repeat("q", 16*1024))
	cases := []struct {
		flags      string
		pattern    string
		wantEvents []int
	}{
		{flags: "-n", pattern: "hit", wantEvents: []int{1, -2}},
		{flags: "-Un", pattern: "hit|\nX", wantEvents: []int{1, -2}},
		{flags: "-vn", pattern: "hit", wantEvents: []int{-1, 2}},
		{flags: "-Uvn", pattern: "hit|\nX", wantEvents: []int{-1, 2}},
	}
	for _, c := range cases {
		compiled := rgTestCompilePatterns(t, c.flags, c.pattern, "input")
		ctx, cancel := context.WithCancel(t.Context())
		scanCtx := &rgTestPatternScanContext{Context: ctx, cancel: cancel, checksLeft: 128}
		var events []int
		limited, err := compiled.scanWithProgress(scanCtx, text, func(hit rgPatternHit) bool {
			events = append(events, int(hit.LineNumber))
			return hit.LineNumber < 2
		}, func(line rgPatternLine) bool {
			events = append(events, -int(line.number))
			return line.number < 2
		})
		cancel()
		if err != nil || limited || !slices.Equal(events, c.wantEvents) {
			t.Errorf("%s got (%v, %v, %v), want (%v, false, nil)", c.flags, events, limited, err, c.wantEvents)
		}
	}
}

// Once the primary quota is spent, the caller owns any unchecked context
// after the admitted match or line. The scanner reports only proved progress.
func TestRgPatternProgressRespectsPrimaryLimit(t *testing.T) {
	const text = "before\nhit hit\nunchecked\nhit\n"
	cases := []struct {
		flags      string
		pattern    string
		wantEvents []int
	}{
		{flags: "-m1", pattern: "hit", wantEvents: []int{-1, 2, 2}},
		{flags: "-Um1", pattern: "hit|\nX", wantEvents: []int{-1, 2}},
	}
	for _, c := range cases {
		compiled := rgTestCompilePatterns(t, c.flags, c.pattern, "input")
		var events []int
		limited, err := compiled.scanWithProgress(t.Context(), []byte(text), func(hit rgPatternHit) bool {
			events = append(events, int(hit.LineNumber))
			return true
		}, func(line rgPatternLine) bool {
			events = append(events, -int(line.number))
			return true
		})
		if err != nil || !limited || !slices.Equal(events, c.wantEvents) {
			t.Errorf("%s got (%v, %v, %v), want (%v, true, nil)", c.flags, events, limited, err, c.wantEvents)
		}
	}
}

// Live earlier branches and a tentative fallback keep potentially selected
// physical lines out of the progress stream until the primary search settles.
func TestRgPatternTrueMultilineProgressRetainsPossibleStarts(t *testing.T) {
	cases := []struct {
		pattern    string
		text       string
		wantEvents []int
		wantMatch  rgPatternSpan
	}{
		{
			pattern: "(?s:head\n.*end)|mid", text: "head\nmid\nend\n",
			wantEvents: []int{1}, wantMatch: rgPatternSpan{Start: 0, End: 12},
		},
		{
			pattern: "(?s:head\n.*end)|head", text: "head\ncontext\nlast",
			wantEvents: []int{1, -2, -3}, wantMatch: rgPatternSpan{Start: 0, End: 4},
		},
	}
	for _, c := range cases {
		compiled := rgTestCompilePatterns(t, "-Un", c.pattern, "input")
		var events []int
		var matched rgPatternSpan
		limited, err := compiled.scanWithProgress(t.Context(), []byte(c.text), func(hit rgPatternHit) bool {
			events = append(events, int(hit.LineNumber))
			matched = hit.Match
			return true
		}, func(line rgPatternLine) bool {
			events = append(events, -int(line.number))
			return true
		})
		if err != nil || limited || matched != c.wantMatch || !slices.Equal(events, c.wantEvents) {
			t.Errorf("%q got (%v, %+v, %v, %v), want (%v, %+v, false, nil)",
				c.pattern, events, matched, limited, err, c.wantEvents, c.wantMatch)
		}
	}
}
