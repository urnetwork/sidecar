//go:build !ios_extension

// Checks pipe diagnostics against captured ripgrep stderr and uses synthetic
// cases for source positions, engine advice and limit messages.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// The bytes in these cases are captured stderr from ripgrep 15.2.0, rev e89fff89ac,
// with its PCRE2 feature on. The spans come from the regex-syntax 0.8.11 parser
// rules and use the effective pattern's byte offsets.
func TestRgPatternDiagnosticCapturedSyntax(t *testing.T) {
	cases := []struct {
		name       string
		diagnostic rgPatternDiagnostic
		stderr     string
		argv       []string
	}{
		{
			name: "single-unclosed",
			argv: []string{"-e", "("},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:()",
				primary: rgPatternSpan{Start: 0, End: 1},
				reason:  "unclosed group",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:()\n" +
				"    ^\n" +
				"error: unclosed group\n",
		},
		{
			name: "multiline-both-spans",
			argv: []string{"-U", "-e", "x\n[abc"},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:x\n[abc)",
				primary: rgPatternSpan{Start: 5, End: 6},
				reason:  "unclosed character class",
			},
			stderr: "rg: regex parse error:\n" +
				"~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n" +
				"1: (?:x\n" +
				"2: [abc)\n" +
				"   ^\n" +
				"~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n" +
				"error: unclosed character class\n",
		},
		{
			name: "multiline-earlier-span",
			argv: []string{"-U", "-e", "a\n(?P<n>b)\n(?P<n>c)"},
			diagnostic: rgPatternDiagnostic{
				kind:      rgPatternDiagnosticSyntax,
				pattern:   "(?:a\n(?P<n>b)\n(?P<n>c))",
				primary:   rgPatternSpan{Start: 18, End: 19},
				secondary: &rgPatternSpan{Start: 9, End: 10},
				reason:    "duplicate capture group name",
			},
			stderr: "rg: regex parse error:\n" +
				"~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n" +
				"1: (?:a\n" +
				"2: (?P<n>b)\n" +
				"       ^\n" +
				"3: (?P<n>c))\n" +
				"       ^\n" +
				"~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n" +
				"error: duplicate capture group name\n",
		},
		{
			name: "duplicate-cross-operands",
			argv: []string{"-e", "(?P<n>a)", "-e", "(?P<n>b)"},
			diagnostic: rgPatternDiagnostic{
				kind:      rgPatternDiagnosticSyntax,
				pattern:   "(?:(?P<n>a))|(?:(?P<n>b))",
				primary:   rgPatternSpan{Start: 20, End: 21},
				secondary: &rgPatternSpan{Start: 7, End: 8},
				reason:    "duplicate capture group name",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:(?P<n>a))|(?:(?P<n>b))\n" +
				"           ^            ^\n" +
				"error: duplicate capture group name\n",
		},
		{
			name: "unicode-missing-property",
			argv: []string{"-e", "\\p{FooNotAProperty}"},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:\\p{FooNotAProperty})",
				primary: rgPatternSpan{Start: 3, End: 22},
				reason:  "Unicode property not found",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:\\p{FooNotAProperty})\n" +
				"       ^^^^^^^^^^^^^^^^^^^\n" +
				"error: Unicode property not found\n",
		},
		{
			name: "unicode-missing-value",
			argv: []string{"-e", "\\p{Script=FooNotAValue}"},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:\\p{Script=FooNotAValue})",
				primary: rgPatternSpan{Start: 3, End: 26},
				reason:  "Unicode property value not found",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:\\p{Script=FooNotAValue})\n" +
				"       ^^^^^^^^^^^^^^^^^^^^^^^\n" +
				"error: Unicode property value not found\n",
		},
		{
			name: "lookahead",
			argv: []string{"-e", "a(?=b)"},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:a(?=b))",
				primary: rgPatternSpan{Start: 4, End: 7},
				reason:  "look-around, including look-ahead and look-behind, is not supported",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:a(?=b))\n" +
				"        ^^^\n" +
				"error: look-around, including look-ahead and look-behind, is not supported\n" +
				"\n" +
				"Consider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\n" +
				"and look-around.\n",
		},
		{
			name: "lookbehind",
			argv: []string{"-e", "(?<=a)b"},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:(?<=a)b)",
				primary: rgPatternSpan{Start: 3, End: 7},
				reason:  "look-around, including look-ahead and look-behind, is not supported",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:(?<=a)b)\n" +
				"       ^^^^\n" +
				"error: look-around, including look-ahead and look-behind, is not supported\n" +
				"\n" +
				"Consider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\n" +
				"and look-around.\n",
		},
		{
			name: "backreference",
			argv: []string{"-e", "(a)\\1"},
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:(a)\\1)",
				primary: rgPatternSpan{Start: 6, End: 8},
				reason:  "backreferences are not supported",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:(a)\\1)\n" +
				"          ^^\n" +
				"error: backreferences are not supported\n" +
				"\n" +
				"Consider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\n" +
				"and look-around.\n",
		},
		{
			name: "default-explicit-backreference",
			// The explicit engine flag is deferred in M11.
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:(a)\\1)",
				primary: rgPatternSpan{Start: 6, End: 8},
				reason:  "backreferences are not supported",
			},
			stderr: "rg: regex parse error:\n" +
				"    (?:(a)\\1)\n" +
				"          ^^\n" +
				"error: backreferences are not supported\n" +
				"\n" +
				"Consider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\n" +
				"and look-around.\n",
		},
	}
	for _, cell := range cases {
		stderr, ok := rgRenderPatternDiagnostic(cell.diagnostic, true)
		if !ok || stderr != cell.stderr {
			t.Errorf("%s produced %q (valid %t), want %q", cell.name, stderr, ok, cell.stderr)
		}
		if cell.argv != nil {
			produced := rgTestCompileDiagnostic(t, cell.argv)
			stderr, ok := rgRenderPatternDiagnostic(*produced.diagnostic, true)
			if !ok || stderr != cell.stderr {
				t.Errorf("%s via compile produced %q (valid %t), want %q", cell.name, stderr, ok, cell.stderr)
			}
		}
	}
}

// Matcher errors about the line terminator or binary byte do not carry a
// source snippet. The flags that led to the rejection live at the caller.
func TestRgPatternDiagnosticCapturedMatcherErrors(t *testing.T) {
	cases := []struct {
		name       string
		diagnostic rgPatternDiagnostic
		stderr     string
		argv       []string
	}{
		{
			name:       "line-actual-newline",
			argv:       []string{"-e", "a\nb"},
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticLineTerminator, terminator: '\n'},
			stderr: "rg: the literal \"\\n\" is not allowed in a regex\n" +
				"\n" +
				"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
				"When multiline mode is enabled, new line characters can be matched.\n",
		},
		{
			name:       "line-escaped-newline",
			argv:       []string{"-e", "\\n"},
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticLineTerminator, terminator: '\n'},
			stderr: "rg: the literal \"\\n\" is not allowed in a regex\n" +
				"\n" +
				"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
				"When multiline mode is enabled, new line characters can be matched.\n",
		},
		{
			name:       "line-hex-newline",
			argv:       []string{"-e", "\\x0A"},
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticLineTerminator, terminator: '\n'},
			stderr: "rg: the literal \"\\n\" is not allowed in a regex\n" +
				"\n" +
				"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
				"When multiline mode is enabled, new line characters can be matched.\n",
		},
		{
			name:       "line-nul-default",
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticBannedByte, terminator: 0},
			stderr: "rg: pattern contains \"\\0\" but it is impossible to match\n" +
				"\n" +
				"Consider enabling text mode with the --text flag (or -a for short). Otherwise,\n" +
				"binary detection is enabled and matching a NUL byte is impossible.\n",
		},
		{
			name:       "line-nul-data",
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticLineTerminator, terminator: 0},
			stderr: "rg: the literal \"\\0\" is not allowed in a regex\n" +
				"\n" +
				"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
				"When multiline mode is enabled, new line characters can be matched.\n",
		},
		{
			name:       "line-crlf-cr",
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticLineTerminator, terminator: '\r'},
			stderr: "rg: the literal \"\\r\" is not allowed in a regex\n" +
				"\n" +
				"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
				"When multiline mode is enabled, new line characters can be matched.\n",
		},
	}
	for _, cell := range cases {
		stderr, ok := rgRenderPatternDiagnostic(cell.diagnostic, true)
		if !ok || stderr != cell.stderr {
			t.Errorf("%s produced %q (valid %t), want %q", cell.name, stderr, ok, cell.stderr)
		}
		if cell.argv != nil {
			produced := rgTestCompileDiagnostic(t, cell.argv)
			stderr, ok := rgRenderPatternDiagnostic(*produced.diagnostic, true)
			if !ok || stderr != cell.stderr {
				t.Errorf("%s via compile produced %q (valid %t), want %q", cell.name, stderr, ok, cell.stderr)
			}
		}
	}
}

// Obtains the diagnostic from the ordinary M11 argument and compile path.
func rgTestCompileDiagnostic(t *testing.T, argv []string) *rgPatternError {
	t.Helper()
	args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
	if err != nil || display != rgArgsDisplayNone || args == nil {
		t.Fatalf("rg %q did not parse as a search: %v", argv, err)
	}
	compiled, err := rgCompilePatterns(t.Context(), args, defaultRgPatternSettings())
	var failure *rgPatternError
	if compiled != nil || !errors.As(err, &failure) || failure == nil || failure.diagnostic == nil || failure.ExitCode() != 2 {
		t.Fatalf("rg %q produced %v and %v, want a typed pattern diagnostic with status 2", argv, compiled, err)
	}
	return failure
}

// Source parsing across operands outranks Unicode translation, and the
// existing matcher-only LF refusal comes after both.
func TestRgPatternDiagnosticStageOrder(t *testing.T) {
	cases := []struct {
		argv    []string
		reason  string
		primary rgPatternSpan
	}{
		{
			argv:    []string{"-e", "\\p{FooNotAProperty}", "-e", "a(?=b)"},
			reason:  "look-around, including look-ahead and look-behind, is not supported",
			primary: rgPatternSpan{Start: 28, End: 31},
		},
		{
			argv:    []string{"-e", "[\\p{FooNotAProperty}\\q]"},
			reason:  "unrecognized escape sequence",
			primary: rgPatternSpan{Start: 23, End: 25},
		},
		{
			argv:    []string{"-e", "[\\p{FooNotAProperty}"},
			reason:  "unclosed character class",
			primary: rgPatternSpan{Start: 3, End: 4},
		},
		{
			argv:    []string{"-e", "\\n", "-e", "\\p{FooNotAProperty}"},
			reason:  "Unicode property not found",
			primary: rgPatternSpan{Start: 10, End: 29},
		},
		{
			argv:    []string{"-e", "\\n", "-e", "(?=x)"},
			reason:  "look-around, including look-ahead and look-behind, is not supported",
			primary: rgPatternSpan{Start: 10, End: 13},
		},
		{
			argv:    []string{"-e", "(?-u:\\p{Greek})", "-e", "\\p{sc=DoesNotExist}"},
			reason:  "Unicode not allowed here",
			primary: rgPatternSpan{Start: 8, End: 17},
		},
	}
	for _, cell := range cases {
		failure := rgTestCompileDiagnostic(t, cell.argv)
		if failure.Reason != cell.reason || failure.diagnostic.primary != cell.primary {
			t.Errorf("rg %q picked %q at %+v, want %q at %+v",
				cell.argv, failure.Reason, failure.diagnostic.primary, cell.reason, cell.primary)
		}
	}
}

// Exact duplicates are removed before checking names. The synthetic group
// still scopes each operand's bare flags in the real matcher.
func TestRgPatternDiagnosticDuplicateOperandAndFlags(t *testing.T) {
	compiled := rgTestCompilePatterns(t, "-o", "-e", "(?i)(?P<n>a)", "-e", "(?i)(?P<n>a)", "-e", "b")
	const source = "A B b a\n"
	actual := rgTestMatchedText(source, rgTestPatternHits(t, compiled, source))
	if want := []string{"A", "b", "a"}; !slices.Equal(actual, want) {
		t.Fatalf("distinct scoped patterns matched %q, want %q", actual, want)
	}
}

// A trailing escape or verbose comment can consume the synthetic closing
// parenthesis. In both cases the real parser points at the wrapper's opening.
func TestRgPatternDiagnosticSyntheticOpening(t *testing.T) {
	for _, pattern := range []string{"tail\\", "(?x)a# trailing comment"} {
		failure := rgTestCompileDiagnostic(t, []string{"-e", pattern})
		if failure.Reason != "unclosed group" || failure.diagnostic.primary != (rgPatternSpan{Start: 0, End: 1}) ||
			failure.diagnostic.pattern != "(?:"+pattern+")" || failure.PatternIndex != 0 || failure.ByteOffset != 0 {
			t.Errorf("rg %q produced %+v at %+v", pattern, failure, failure.diagnostic.primary)
		}
	}
}

// Synthetic locations retain their exact display span and use the adjacent
// boundary for the separate original-operand location.
func TestRgPatternDiagnosticSyntheticOperandOrigin(t *testing.T) {
	cases := []struct {
		operand     string
		origin      int
		primary     rgPatternSpan
		wantPattern string
		wantStderr  string
	}{
		{
			operand: "x(", origin: 0, primary: rgPatternSpan{Start: 0, End: 1},
			wantPattern: "(?:x()",
			wantStderr:  "rg: regex parse error:\n    (?:x()\n    ^\nerror: unclosed group\n",
		},
		{
			operand: "x)", origin: 2, primary: rgPatternSpan{Start: 5, End: 6},
			wantPattern: "(?:x))",
			wantStderr:  "rg: regex parse error:\n    (?:x))\n         ^\nerror: unopened group\n",
		},
	}
	for _, cell := range cases {
		failure := rgTestCompileDiagnostic(t, []string{"-e", cell.operand})
		stderr, ok := rgRenderPatternDiagnostic(*failure.diagnostic, false)
		if failure.PatternIndex != 0 || failure.Pattern != cell.operand || failure.ByteOffset != cell.origin ||
			failure.diagnostic.primary != cell.primary || failure.diagnostic.pattern != cell.wantPattern ||
			!ok || stderr != cell.wantStderr {
			t.Errorf("rg %q produced original offset %d, span %+v and stderr %q",
				cell.operand, failure.ByteOffset, failure.diagnostic.primary, stderr)
		}
	}
}

// A numeric scalar can follow the initial capture-name character. It
// remains invalid in initial position, where its full UTF-8 span is reported.
func TestRgPatternDiagnosticCaptureNameNumericSuffix(t *testing.T) {
	compiled := rgTestCompilePatterns(t, "-o", "(?P<a²>x)")
	const input = "xy\n"
	actual := rgTestMatchedText(input, rgTestPatternHits(t, compiled, input))
	if want := []string{"x"}; !slices.Equal(actual, want) {
		t.Fatalf("capture with a numeric suffix matched %q, want %q", actual, want)
	}

	failure := rgTestCompileDiagnostic(t, []string{"-e", "(?P<²a>x)"})
	stderr, ok := rgRenderPatternDiagnostic(*failure.diagnostic, false)
	const want = "rg: regex parse error:\n    (?:(?P<²a>x))\n           ^\nerror: invalid capture group character\n"
	if failure.ByteOffset != 4 || failure.diagnostic.primary != (rgPatternSpan{Start: 7, End: 9}) ||
		!ok || stderr != want {
		t.Fatalf("leading numeric scalar produced original offset %d, span %+v and stderr %q",
			failure.ByteOffset, failure.diagnostic.primary, stderr)
	}
}

// The grouping used for source diagnostics leaves the ordinary operand and
// alternative structure within its existing local compiler budget.
func TestRgPatternDiagnosticPreservesLocalCompileBounds(t *testing.T) {
	settings := defaultRgPatternSettings()
	settings.MaxSyntaxNodeCount = 6
	settings.MaxNestingDepth = 1
	args := &rgArgs{Patterns: []string{"(x)", "(y)"}}
	compiled, err := rgCompilePatterns(t.Context(), args, settings)
	if err != nil {
		t.Fatal(err)
	}
	const source = "xy\n"
	actual := rgTestMatchedText(source, rgTestPatternHits(t, compiled, source))
	if want := []string{"x", "y"}; !slices.Equal(actual, want) {
		t.Fatalf("bounded operands matched %q, want %q", actual, want)
	}

	settings.MaxSyntaxNodeCount = defaultRgPatternSettings().MaxSyntaxNodeCount
	args.Patterns = []string{")(x)("}
	compiled, err = rgCompilePatterns(t.Context(), args, settings)
	if err != nil {
		t.Fatalf("one real group after an early wrapper close: %v", err)
	}
	actual = rgTestMatchedText(source, rgTestPatternHits(t, compiled, source))
	if want := []string{"x"}; !slices.Equal(actual, want) {
		t.Fatalf("one real group after an early wrapper close matched %q, want %q", actual, want)
	}

	for _, patterns := range [][]string{{"first\\", "second\\", "third\\"}, {")((x))("}} {
		args.Patterns = patterns
		compiled, err = rgCompilePatterns(t.Context(), args, settings)
		var failure *rgPatternError
		if compiled != nil || !errors.As(err, &failure) || failure == nil ||
			failure.Kind != rgPatternLimitError || failure.Reason != "regex nests too deeply" {
			t.Fatalf("operands %q beyond the local nesting bound compiled to %v and %v", patterns, compiled, err)
		}
	}
}

// Byte matching at the Go backend remains available for the future binary
// policy to select. This compiler's existing LF rule is independent.
func TestRgPatternDiagnosticPreservesByteMatching(t *testing.T) {
	compiled := rgTestCompilePatterns(t, "-o", "-e", "\\x00")
	const source = "a\x00b\n"
	actual := rgTestMatchedText(source, rgTestPatternHits(t, compiled, source))
	if want := []string{"\x00"}; !slices.Equal(actual, want) {
		t.Fatalf("byte matching produced %q, want %q", actual, want)
	}
}

// Engine advice depends on the supplied build feature. In that build the
// upstream default-engine checks also see literal words in the source excerpt.
func TestRgPatternDiagnosticPcre2Advice(t *testing.T) {
	look := rgPatternDiagnostic{
		kind:    rgPatternDiagnosticSyntax,
		pattern: "(?:a(?=b))",
		primary: rgPatternSpan{Start: 4, End: 7},
		reason:  "look-around, including look-ahead and look-behind, is not supported",
	}
	const without = "rg: regex parse error:\n    (?:a(?=b))\n        ^^^\n" +
		"error: look-around, including look-ahead and look-behind, is not supported\n"
	if stderr, ok := rgRenderPatternDiagnostic(look, false); !ok || stderr != without {
		t.Errorf("ordinary build produced %q (valid %t), want %q", stderr, ok, without)
	}
	mentioned := rgPatternDiagnostic{
		kind:    rgPatternDiagnosticSyntax,
		pattern: "(?:backreferences\\q)",
		primary: rgPatternSpan{Start: 17, End: 19},
		reason:  "unrecognized escape sequence",
	}
	const with = "rg: regex parse error:\n    (?:backreferences\\q)\n                     ^^\n" +
		"error: unrecognized escape sequence\n\n" +
		"Consider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\n" +
		"and look-around.\n"
	if stderr, ok := rgRenderPatternDiagnostic(mentioned, true); !ok || stderr != with {
		t.Errorf("reference feature build produced %q (valid %t), want %q", stderr, ok, with)
	}
}

// Synthetic spans cover UTF-8 scalar columns, zero-width locations, CRLF
// display, line-number padding and the separate multiline range note.
func TestRgPatternDiagnosticSourcePositions(t *testing.T) {
	const divider = "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
	cases := []struct {
		name       string
		diagnostic rgPatternDiagnostic
		stderr     string
	}{
		{
			name: "scalar columns count a tab and a combining mark once",
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "(?:α\t😀e\u0301\\q)",
				primary: rgPatternSpan{Start: 13, End: 15},
				reason:  "unrecognized escape sequence",
			},
			stderr: "rg: regex parse error:\n    (?:α\t😀e\u0301\\q)\n            ^^\n" +
				"error: unrecognized escape sequence\n",
		},
		{
			name: "a multiline span ends at column one",
			diagnostic: rgPatternDiagnostic{
				kind:      rgPatternDiagnosticSyntax,
				pattern:   "(?:a\r\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk)",
				primary:   rgPatternSpan{Start: 3, End: 22},
				secondary: &rgPatternSpan{Start: 26, End: 26},
				reason:    "exceed the maximum number of nested parentheses/brackets (250)",
			},
			stderr: "rg: regex parse error:\n" + divider + "\n" +
				" 1: (?:a\n 2: b\n 3: c\n 4: d\n 5: e\n 6: f\n 7: g\n 8: h\n 9: i\n10: j\n11: k)\n" +
				"      ^\n" + divider + "\non line 1 (column 4) through line 10 (column 0)\n" +
				"error: exceed the maximum number of nested parentheses/brackets (250)\n",
		},
		{
			name: "the virtual final line after a newline is not printed",
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "a\r\n",
				primary: rgPatternSpan{Start: 3, End: 3},
				reason:  "repetition quantifier expects a valid decimal",
			},
			stderr: "rg: regex parse error:\n" + divider + "\n1: a\n" + divider +
				"\nerror: repetition quantifier expects a valid decimal\n",
		},
		{
			name: "bare carriage return remains a source character",
			diagnostic: rgPatternDiagnostic{
				kind:    rgPatternDiagnosticSyntax,
				pattern: "a\r\\q",
				primary: rgPatternSpan{Start: 2, End: 4},
				reason:  "unrecognized escape sequence",
			},
			stderr: "rg: regex parse error:\n    a\r\\q\n      ^^\nerror: unrecognized escape sequence\n",
		},
	}
	for _, cell := range cases {
		stderr, ok := rgRenderPatternDiagnostic(cell.diagnostic, false)
		if !ok || stderr != cell.stderr {
			t.Errorf("%s produced %q (valid %t), want %q", cell.name, stderr, ok, cell.stderr)
		}
	}
}

// Keeps the upstream byte limit and the local instruction limit distinct.
func TestRgPatternDiagnosticLimits(t *testing.T) {
	cases := []struct {
		diagnostic rgPatternDiagnostic
		stderr     string
	}{
		{
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticSizeLimit, sizeLimit: 104857600},
			stderr:     "rg: compiled regex exceeds size limit of 104857600\n",
		},
		{
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticSizeLimit},
			stderr:     "rg: compiled regex exceeds size limit of 0\n",
		},
		{
			diagnostic: rgPatternDiagnostic{kind: rgPatternDiagnosticPlain, reason: "compiled regex exceeds the instruction limit"},
			stderr:     "rg: compiled regex exceeds the instruction limit\n",
		},
	}
	for _, cell := range cases {
		stderr, ok := rgRenderPatternDiagnostic(cell.diagnostic, false)
		if !ok || stderr != cell.stderr {
			t.Errorf("limit produced %q (valid %t), want %q", stderr, ok, cell.stderr)
		}
	}
}

// The renderer neither clamps invalid spans nor invents an error reason.
func TestRgPatternDiagnosticRefusesInvalidData(t *testing.T) {
	cases := []rgPatternDiagnostic{
		{},
		{kind: rgPatternDiagnosticKind(255)},
		{kind: rgPatternDiagnosticSyntax, pattern: "\xff", reason: "invalid UTF-8"},
		{kind: rgPatternDiagnosticSyntax, pattern: "α", primary: rgPatternSpan{Start: 1, End: 2}, reason: "split start"},
		{kind: rgPatternDiagnosticSyntax, pattern: "α", primary: rgPatternSpan{Start: 0, End: 1}, reason: "split end"},
		{kind: rgPatternDiagnosticSyntax, pattern: "a", primary: rgPatternSpan{Start: 1, End: 0}, reason: "reversed"},
		{kind: rgPatternDiagnosticSyntax, pattern: "a", primary: rgPatternSpan{Start: -1, End: 0}, reason: "negative"},
		{kind: rgPatternDiagnosticSyntax, pattern: "a", secondary: &rgPatternSpan{Start: 1, End: 2}, reason: "out of bounds"},
		{kind: rgPatternDiagnosticLineTerminator, terminator: 'a'},
		{kind: rgPatternDiagnosticBannedByte, terminator: '\n'},
		{kind: rgPatternDiagnosticPlain},
	}
	for _, cell := range cases {
		if stderr, ok := rgRenderPatternDiagnostic(cell, true); ok || stderr != "" {
			t.Errorf("malformed diagnostic %+v produced %q (valid %t)", cell, stderr, ok)
		}
	}
}
