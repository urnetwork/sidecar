//go:build !ios_extension

// Source fixtures for GNU pattern modes, C-locale spans, and the shared machine's limits.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Compiles and searches one borrowed record through the shared byte machine.
func rgGnuTestSpan(t *testing.T, options rgGnuPatternOptions, patterns []string, record string, start int) (rgPatternSpan, bool) {
	t.Helper()
	program, err := rgCompileGnuPatterns(t.Context(), patterns, options, defaultRgPatternSettings(), defaultRgGnuSettings())
	if err != nil {
		t.Fatalf("grep mode %d patterns %q failed to compile: %v", options.Mode, patterns, err)
	}
	span, found, err := newRgPatternMachine(program).findGnuLongest(t.Context(), []byte(record), start)
	if err != nil {
		t.Fatal(err)
	}
	return span, found
}

// GNU matching prefers an earlier start, then the longer span at that start,
// including alternatives supplied as separate operands or in fixed mode.
func TestRgGnuLeftmostLongest(t *testing.T) {
	cases := []struct {
		mode     rgGnuPatternMode
		patterns []string
		record   string
		want     rgPatternSpan
	}{
		{mode: rgGnuBasic, patterns: []string{"a\\|aa"}, record: "zaaa", want: rgPatternSpan{Start: 1, End: 3}},
		{mode: rgGnuExtended, patterns: []string{"a|aa"}, record: "zaaa", want: rgPatternSpan{Start: 1, End: 3}},
		{mode: rgGnuExtended, patterns: []string{"aa|a"}, record: "zaaa", want: rgPatternSpan{Start: 1, End: 3}},
		{mode: rgGnuExtended, patterns: []string{"a", "aa"}, record: "zaaa", want: rgPatternSpan{Start: 1, End: 3}},
		{mode: rgGnuFixed, patterns: []string{"a", "aa"}, record: "zaaa", want: rgPatternSpan{Start: 1, End: 3}},
		{mode: rgGnuExtended, patterns: []string{"ab|bcde"}, record: "abcde", want: rgPatternSpan{Start: 0, End: 2}},
		{mode: rgGnuExtended, patterns: []string{"a.*z|b"}, record: "abz", want: rgPatternSpan{Start: 0, End: 3}},
		{mode: rgGnuExtended, patterns: []string{"|b"}, record: "b", want: rgPatternSpan{Start: 0, End: 1}},
	}
	for _, c := range cases {
		got, found := rgGnuTestSpan(t, rgGnuPatternOptions{Mode: c.mode}, c.patterns, c.record, 0)
		if !found || got != c.want {
			t.Errorf("mode %d patterns %q on %q = %+v, found %v, want %+v", c.mode, c.patterns, c.record, got, found, c.want)
		}
	}
}

// BRE uses escaped grouping, intervals, and some quantifiers. Its anchors and
// leading star depend on their position within a branch.
func TestRgGnuBasicPatterns(t *testing.T) {
	cases := []struct {
		pattern string
		record  string
		match   string
	}{
		{pattern: "^\\(ab\\|a\\)\\{2,3\\}$", record: "ababab", match: "ababab"},
		{pattern: "ab\\+c\\?", record: "abb cz", match: "abb"},
		{pattern: "a\\{2\\}b\\{1,\\}", record: "xaabbbz", match: "aabbb"},
		{pattern: "x\\{,\\}y", record: "zxxxy", match: "xxxy"},
		{pattern: "^x\\{,\\}y$", record: "y", match: "y"},
		{pattern: "(a|b)+?{2}", record: "x(a|b)+?{2}y", match: "(a|b)+?{2}"},
		{pattern: "a^b$c", record: "za^b$cz", match: "a^b$c"},
		{pattern: "^*x", record: "*xx", match: "*x"},
		{pattern: "\\(no\\|^*\\)$", record: "*", match: "*"},
	}
	for _, c := range cases {
		got, found := rgGnuTestSpan(t, rgGnuPatternOptions{}, []string{c.pattern}, c.record, 0)
		start := strings.Index(c.record, c.match)
		want := rgPatternSpan{Start: start, End: start + len(c.match)}
		if !found || got != want {
			t.Errorf("BRE %q on %q = %+v, found %v, want %+v", c.pattern, c.record, got, found, want)
		}
	}
}

// ERE keeps ordinary unmatched right parentheses and non-interval braces literal.
func TestRgGnuExtendedPatterns(t *testing.T) {
	cases := []struct {
		pattern string
		record  string
		match   string
	}{
		{pattern: "^(ab|a){2,3}$", record: "ababab", match: "ababab"},
		{pattern: "a{,3}", record: "aaaa", match: "aaa"},
		{pattern: "x{,}y", record: "zxxxy", match: "xxxy"},
		{pattern: "^x{,}y$", record: "y", match: "y"},
		{pattern: "ab+c?", record: "zabbcz", match: "abbc"},
		{pattern: "foo)bar", record: "foo)bar", match: "foo)bar"},
		{pattern: "a{literal}", record: "xa{literal}y", match: "a{literal}"},
		{pattern: "a\\+b\\[c\\]", record: "a+b[c]", match: "a+b[c]"},
		{pattern: "a{0,2048}b", record: strings.Repeat("a", 1024) + "b", match: strings.Repeat("a", 1024) + "b"},
	}
	for _, c := range cases {
		got, found := rgGnuTestSpan(t, rgGnuPatternOptions{Mode: rgGnuExtended}, []string{c.pattern}, c.record, 0)
		start := strings.Index(c.record, c.match)
		want := rgPatternSpan{Start: start, End: start + len(c.match)}
		if !found || got != want {
			t.Errorf("ERE %q on %q = %+v, found %v, want %+v", c.pattern, c.record, got, found, want)
		}
	}
}

// Fixed operands treat punctuation as bytes and split multiple patterns at LF.
func TestRgGnuFixedAndRawBytes(t *testing.T) {
	cases := []struct {
		patterns []string
		record   string
		foldCase bool
		want     rgPatternSpan
	}{
		{patterns: []string{"a+b\nA+B[1]"}, record: "za+b[1]z", foldCase: true, want: rgPatternSpan{Start: 1, End: 7}},
		{patterns: []string{"^.[*]$"}, record: "z^.[*]$z", want: rgPatternSpan{Start: 1, End: 7}},
		{patterns: []string{"\xc3"}, record: "\xc3\xa9", want: rgPatternSpan{Start: 0, End: 1}},
		{patterns: []string{"\xff\x00"}, record: "x\xff\x00y", want: rgPatternSpan{Start: 1, End: 3}},
	}
	for _, c := range cases {
		options := rgGnuPatternOptions{Mode: rgGnuFixed, IgnoreCase: c.foldCase}
		got, found := rgGnuTestSpan(t, options, c.patterns, c.record, 0)
		if !found || got != c.want {
			t.Errorf("fixed %q on %q = %+v, found %v, want %+v", c.patterns, c.record, got, found, c.want)
		}
	}
}

// POSIX classes, bracket literals, and GNU boundaries follow the C locale.
func TestRgGnuByteClassesAndBoundaries(t *testing.T) {
	cases := []struct {
		pattern string
		record  string
		fold    bool
		word    bool
		line    bool
		start   int
		want    rgPatternSpan
		found   bool
	}{
		{pattern: "[[:upper:][:digit:]]+", record: "!A09x", want: rgPatternSpan{Start: 1, End: 4}, found: true},
		{pattern: "[^[:upper:]]+", record: "aA09", fold: true, want: rgPatternSpan{Start: 2, End: 4}, found: true},
		{pattern: "[^a-c]+", record: "AbCD", fold: true, want: rgPatternSpan{Start: 3, End: 4}, found: true},
		{pattern: "[]-]+", record: "a]-b", want: rgPatternSpan{Start: 1, End: 3}, found: true},
		{pattern: "^[a-z\\]+$", record: "a\\x", want: rgPatternSpan{Start: 0, End: 3}, found: true},
		{pattern: "[[.a.]-[.c.]]+", record: "cabd", want: rgPatternSpan{Start: 0, End: 3}, found: true},
		{pattern: "[[=a=]]", record: "za", want: rgPatternSpan{Start: 1, End: 2}, found: true},
		{pattern: "\\w+\\s\\W", record: "a1_ !b", want: rgPatternSpan{Start: 0, End: 5}, found: true},
		{pattern: "\\<cat\\>", record: "scat cat", start: 1, want: rgPatternSpan{Start: 5, End: 8}, found: true},
		{pattern: "\\bcat\\b", record: "scatter cat", want: rgPatternSpan{Start: 8, End: 11}, found: true},
		{pattern: "\\Bcat\\B", record: "scats cat", want: rgPatternSpan{Start: 1, End: 4}, found: true},
		{pattern: "@", record: "a@ @", word: true, want: rgPatternSpan{Start: 3, End: 4}, found: true},
		{pattern: "a|a-", record: "a-b", word: true, want: rgPatternSpan{Start: 0, End: 1}, found: true},
		{pattern: "cat", record: "cat cat", word: true, line: true},
		{pattern: "cat", record: "CAT", fold: true, line: true, want: rgPatternSpan{Start: 0, End: 3}, found: true},
		{pattern: "a.b", record: "a\x00b", want: rgPatternSpan{Start: 0, End: 3}, found: true},
	}
	for _, c := range cases {
		options := rgGnuPatternOptions{Mode: rgGnuExtended, IgnoreCase: c.fold, WholeWord: c.word, WholeLine: c.line}
		got, found := rgGnuTestSpan(t, options, []string{c.pattern}, c.record, c.start)
		if found != c.found || got != c.want {
			t.Errorf("pattern %q with %+v on %q from %d = %+v, found %v, want %+v, found %v",
				c.pattern, options, c.record, c.start, got, found, c.want, c.found)
		}
	}
}

// GNU's omitted-bracket diagnostic leaves ordinary punctuation and nested POSIX members usable in either regex mode.
func TestRgGnuOrdinaryBracketLists(t *testing.T) {
	cases := []struct {
		pattern string
		matches string
		refuses string
	}{
		{pattern: "[.a.]", matches: ".a", refuses: "=b"},
		{pattern: "[=a=]", matches: "=a", refuses: ".b"},
		{pattern: "[:a-z:]", matches: ":amz", refuses: "-A"},
		{pattern: "[a-b-]", matches: "-ab", refuses: "cA"},
		{pattern: "[:::]", matches: ":", refuses: "a="},
		{pattern: "[:[:digit:]:]", matches: ":05", refuses: "ad"},
		{pattern: "[:[.a.]:]", matches: ":a", refuses: ".b"},
		{pattern: "[:[=a=]:]", matches: ":a", refuses: "=b"},
	}
	for _, mode := range []rgGnuPatternMode{rgGnuBasic, rgGnuExtended} {
		for _, c := range cases {
			program, err := rgCompileGnuPatterns(t.Context(), []string{c.pattern}, rgGnuPatternOptions{Mode: mode}, defaultRgPatternSettings(), defaultRgGnuSettings())
			if err != nil {
				t.Fatalf("mode %d pattern %q failed to compile: %v", mode, c.pattern, err)
			}
			machine := newRgPatternMachine(program)
			for _, value := range c.matches + c.refuses {
				want := strings.ContainsRune(c.matches, value)
				span, found, err := machine.findGnuLongest(t.Context(), []byte(string(value)), 0)
				if err != nil || found != want || found && span != (rgPatternSpan{Start: 0, End: 1}) {
					t.Errorf("mode %d pattern %q on %q = %+v, found %v, error %v, want match %v",
						mode, c.pattern, value, span, found, err, want)
				}
			}
		}
	}
}

// An empty operand selects an empty span. An empty input set selects no records.
func TestRgGnuEmptyPatterns(t *testing.T) {
	cases := []struct {
		patterns []string
		record   string
		start    int
		want     rgPatternSpan
		found    bool
	}{
		{patterns: nil, record: "text"},
		{patterns: []string{""}, record: "", want: rgPatternSpan{}, found: true},
		{patterns: []string{"nonmatch\n"}, record: "text", start: 2, want: rgPatternSpan{Start: 2, End: 2}, found: true},
		{patterns: []string{"^"}, record: "text", start: 1},
		{patterns: []string{"$"}, record: "text", start: 4, want: rgPatternSpan{Start: 4, End: 4}, found: true},
	}
	for _, c := range cases {
		got, found := rgGnuTestSpan(t, rgGnuPatternOptions{Mode: rgGnuExtended}, c.patterns, c.record, c.start)
		if got != c.want || found != c.found {
			t.Errorf("patterns %q on %q from %d = %+v, found %v, want %+v, found %v",
				c.patterns, c.record, c.start, got, found, c.want, c.found)
		}
	}
}

// Unsupported back-references and malformed constructs fail at their original source.
func TestRgGnuPatternRefusals(t *testing.T) {
	cases := []struct {
		mode    rgGnuPatternMode
		operand string
		offset  int
		reason  string
	}{
		{mode: rgGnuBasic, operand: "safe\n\\(a\\)\\1", offset: 10, reason: "back-references"},
		{mode: rgGnuExtended, operand: "(a)\\1", offset: 3, reason: "back-references"},
		{mode: rgGnuBasic, operand: "\\)", offset: 0, reason: "unmatched"},
		{mode: rgGnuExtended, operand: "(foo", offset: 0, reason: "unclosed"},
		{mode: rgGnuExtended, operand: "a\\", offset: 1, reason: "backslash"},
		{mode: rgGnuExtended, operand: "[z-a]", offset: 2, reason: "bracket range"},
		{mode: rgGnuBasic, operand: "[a-b-c]", offset: 4, reason: "bracket range"},
		{mode: rgGnuExtended, operand: "[a-b-c]", offset: 4, reason: "bracket range"},
		{mode: rgGnuBasic, operand: "[:alpha:]", offset: 0, reason: "outer bracket"},
		{mode: rgGnuExtended, operand: "[:alpha:]", offset: 0, reason: "outer bracket"},
		{mode: rgGnuExtended, operand: "[:z:]", offset: 0, reason: "outer bracket"},
		{mode: rgGnuExtended, operand: "[[:unknown:]]", offset: 1, reason: "character class"},
		{mode: rgGnuExtended, operand: "x{32768}", offset: 2, reason: "interval limit"},
		{mode: rgGnuExtended, operand: "x{5,4}", offset: 1, reason: "count range"},
		{mode: rgGnuBasic, operand: "x\\{2}", offset: 1, reason: "counted repetition"},
	}
	for _, c := range cases {
		_, err := rgCompileGnuPatterns(t.Context(), []string{"first", c.operand}, rgGnuPatternOptions{Mode: c.mode}, defaultRgPatternSettings(), defaultRgGnuSettings())
		var diagnostic *rgPatternError
		if !errors.As(err, &diagnostic) || diagnostic.PatternIndex != 1 || diagnostic.Pattern != c.operand ||
			diagnostic.ByteOffset != c.offset || diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Reason, c.reason) {
			t.Errorf("mode %d operand %q at %d = %+v, want %s", c.mode, c.operand, c.offset, err, c.reason)
		}
	}
}

// GNU lowering observes the shared argument, syntax, class, depth, and program budgets.
func TestRgGnuPatternBudgets(t *testing.T) {
	cases := []struct {
		pattern string
		change  func(*rgPatternSettings)
	}{
		{pattern: "abc", change: func(settings *rgPatternSettings) { settings.MaxSyntaxNodeCount = 2 }},
		{pattern: "(((a)))", change: func(settings *rgPatternSettings) { settings.MaxNestingDepth = 2 }},
		{pattern: "[[:digit:]a]", change: func(settings *rgPatternSettings) { settings.MaxRangeWorkCount = 1 }},
		{pattern: "a{10,12}", change: func(settings *rgPatternSettings) { settings.MaxInstructionCount = 16 }},
		{pattern: strings.Repeat("\n", defaultRgArgsSettings().MaxArgCount), change: func(*rgPatternSettings) {}},
		{pattern: strings.Repeat("a", defaultRgArgsSettings().MaxArgByteCount+1), change: func(*rgPatternSettings) {}},
	}
	for index, c := range cases {
		settings := defaultRgPatternSettings()
		c.change(&settings)
		_, err := rgCompileGnuPatterns(t.Context(), []string{c.pattern}, rgGnuPatternOptions{Mode: rgGnuExtended}, settings, defaultRgGnuSettings())
		var diagnostic *rgPatternError
		if !errors.As(err, &diagnostic) || diagnostic.Kind != rgPatternLimitError {
			t.Errorf("budget case %d = %v, want a pattern limit error", index, err)
		}
	}
}

// Repeated bracket bytes cost work before coalescing. Case folding charges for its own pass.
func TestRgGnuBracketRangeBudget(t *testing.T) {
	cases := []struct {
		pattern    string
		budget     int
		ignoreCase bool
		wantLimit  bool
	}{
		{pattern: "[aaaa]", budget: 4},
		{pattern: "[aaaaa]", budget: 4, wantLimit: true},
		{pattern: "[abab]", budget: 4},
		{pattern: "[ababa]", budget: 4, wantLimit: true},
		{pattern: "[a-b-]", budget: 3},
		{pattern: "[a-b-]", budget: 2, wantLimit: true},
		{pattern: "[aaaa]", budget: 5, ignoreCase: true},
		{pattern: "[aaaa]", budget: 4, ignoreCase: true, wantLimit: true},
	}
	for _, c := range cases {
		settings := defaultRgPatternSettings()
		settings.MaxRangeWorkCount = c.budget
		options := rgGnuPatternOptions{Mode: rgGnuExtended, IgnoreCase: c.ignoreCase}
		_, err := rgCompileGnuPatterns(t.Context(), []string{c.pattern}, options, settings, defaultRgGnuSettings())
		var diagnostic *rgPatternError
		limited := errors.As(err, &diagnostic) && diagnostic.Kind == rgPatternLimitError
		if limited != c.wantLimit || !c.wantLimit && err != nil {
			t.Errorf("%q with budget %d and case folding %v = %v, want a limit error %v", c.pattern, c.budget, c.ignoreCase, err, c.wantLimit)
		}
	}
}

// Canceled callers can stop compiling and matching before touching a borrowed record.
func TestRgGnuPatternCancellation(t *testing.T) {
	settings := defaultRgPatternSettings()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := rgCompileGnuPatterns(ctx, []string{"a|ab"}, rgGnuPatternOptions{Mode: rgGnuExtended}, settings, defaultRgGnuSettings()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled compile = %v", err)
	}
	program, err := rgCompileGnuPatterns(t.Context(), []string{"a|ab"}, rgGnuPatternOptions{Mode: rgGnuExtended}, settings, defaultRgGnuSettings())
	if err != nil {
		t.Fatal(err)
	}
	machine := newRgPatternMachine(program)
	if _, found, err := machine.findGnuLongest(ctx, []byte("ab"), 0); found || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled match found %v, error %v", found, err)
	}
}

// A caller selecting Rust patterns, as the future Pi-object adapter will do,
// still uses ordered alternatives on the same machine.
func TestRgGnuKeepsRustAlternativePriority(t *testing.T) {
	const pattern = "a|aa"
	record := []byte("aa")
	rust := rgTestCompilePatterns(t, "-e", pattern)
	gotRust, foundRust, err := newRgPatternMachine(rust.program).find(t.Context(), record, 0)
	if err != nil || !foundRust || gotRust != (rgPatternSpan{Start: 0, End: 1}) {
		t.Fatalf("Rust match = %+v, found %v, error %v", gotRust, foundRust, err)
	}
	gotGnu, foundGnu := rgGnuTestSpan(t, rgGnuPatternOptions{Mode: rgGnuExtended}, []string{pattern}, string(record), 0)
	if !foundGnu || gotGnu != (rgPatternSpan{Start: 0, End: 2}) {
		t.Fatalf("GNU match = %+v, found %v", gotGnu, foundGnu)
	}
}
