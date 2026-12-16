//go:build !ios_extension

// Pinned ripgrep 15.2.0 pipe cases at the resolved input boundary, plus
// Sidecar's output limits. These fixtures need neither files nor a subprocess.

package sidecar

import (
	"math"
	"slices"
	"testing"
)

// Parses the same argv the reference fixture uses.
func rgSummaryTestArgs(t *testing.T, argv []string) *rgArgs {
	t.Helper()
	args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
	if err != nil || args == nil || display != rgArgsDisplayNone {
		t.Fatalf("parse %q: args %v, display %v, error %v", argv, args, display, err)
	}
	return args
}

// The count modes use the effective line count or the occurrence count, and
// prefix paths according to what was requested even in a one-file walk.
func TestRgSummaryReferenceCounts(t *testing.T) {
	one := rgSummaryInput{
		Path: "walk/one.txt", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1, OccurrenceCount: 2,
	}
	unicode := rgSummaryInput{
		Path: "unicode.txt", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1, OccurrenceCount: 3,
	}
	inverted := rgSummaryInput{
		Path: "input.txt", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 2,
	}
	spanning := rgSummaryInput{
		Path: "input.txt", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1, OccurrenceCount: 1,
	}
	separate := rgSummaryInput{
		Path: "input.txt", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 3, OccurrenceCount: 4,
	}
	zero := rgSummaryInput{Path: "zero.txt", SearchOutcome: rgSummarySearchComplete}
	cases := []struct {
		argv         []string
		input        rgSummaryInput
		prefixPath   bool
		printedCount uint64
		stdout       string
	}{
		{argv: []string{"-c", "aa", "walk/one.txt"}, input: one, printedCount: 1, stdout: "1\n"},
		{argv: []string{"-c", "aa", "walk"}, input: one, prefixPath: true, printedCount: 1, stdout: "walk/one.txt:1\n"},
		{argv: []string{"-co", "aa", "walk/one.txt"}, input: one, printedCount: 2, stdout: "2\n"},
		{argv: []string{"-c", "a*", "unicode.txt"}, input: unicode, printedCount: 1, stdout: "1\n"},
		{argv: []string{"-co", "a*", "unicode.txt"}, input: unicode, printedCount: 3, stdout: "3\n"},
		{argv: []string{"-cv", "aa", "input.txt"}, input: inverted, printedCount: 2, stdout: "2\n"},
		{argv: []string{"-cov", "aa", "input.txt"}, input: inverted, printedCount: 2, stdout: "2\n"},
		{argv: []string{"-Uc", "aa\naa", "input.txt"}, input: spanning, printedCount: 1, stdout: "1\n"},
		{argv: []string{"-Uco", "aa\naa", "input.txt"}, input: spanning, printedCount: 1, stdout: "1\n"},
		{argv: []string{"-Uc", "aa", "input.txt"}, input: separate, printedCount: 3, stdout: "3\n"},
		{argv: []string{"-Uco", "aa", "input.txt"}, input: separate, printedCount: 4, stdout: "4\n"},
		{argv: []string{"-c", "aa", "zero.txt"}, input: zero},
	}
	for _, cell := range cases {
		args := rgSummaryTestArgs(t, cell.argv)
		options := rgSummaryPrintOptions{PrefixCountPath: cell.prefixPath}
		sources := rgSummarySources{Search: slices.Values([]rgSummaryInput{cell.input})}
		expected := rgSummaryResult{Stdout: cell.stdout, PrintedFileCount: 1, PrintedMatchCount: cell.printedCount}
		if cell.stdout == "" {
			expected = rgSummaryResult{ExitCode: 1}
		}
		if result := rgPrintSummary(args, options, sources); result != expected {
			t.Errorf("%q: got %+v, want %+v", cell.argv, result, expected)
		}
	}
}

// Uses the final mode even when earlier switches requested a different source.
func TestRgSummaryReferenceModePrecedence(t *testing.T) {
	cases := []struct {
		argv     []string
		list     bool
		expected rgSummaryResult
	}{
		{argv: []string{"-lc", "aa", "a"}, expected: rgSummaryResult{Stdout: "1\n", PrintedFileCount: 1, PrintedMatchCount: 1}},
		{argv: []string{"-cl", "aa", "a"}, expected: rgSummaryResult{Stdout: "a\n", PrintedFileCount: 1}},
		{argv: []string{"-c", "--files", "a"}, list: true, expected: rgSummaryResult{Stdout: "a\n", PrintedFileCount: 1}},
		{argv: []string{"--files", "-c", "aa", "a"}, expected: rgSummaryResult{Stdout: "1\n", PrintedFileCount: 1, PrintedMatchCount: 1}},
		{argv: []string{"--files-without-match", "-l", "aa", "a"}, expected: rgSummaryResult{Stdout: "a\n", PrintedFileCount: 1}},
		{argv: []string{"-l", "--files-without-match", "aa", "a"}, expected: rgSummaryResult{ExitCode: 1}},
	}
	for _, cell := range cases {
		args := rgSummaryTestArgs(t, cell.argv)
		listCalled, searchCalled := false, false
		sources := rgSummarySources{
			List: func(yield func(rgSummaryInput) bool) {
				listCalled = true
				yield(rgSummaryInput{Path: "a"})
			},
			Search: func(yield func(rgSummaryInput) bool) {
				searchCalled = true
				yield(rgSummaryInput{Path: "a", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1, OccurrenceCount: 1})
			},
		}
		result := rgPrintSummary(args, rgSummaryPrintOptions{}, sources)
		if result != cell.expected || listCalled != cell.list || searchCalled == cell.list {
			t.Errorf("%q: got %+v with list %t and search %t, want %+v with list %t and search %t",
				cell.argv, result, listCalled, searchCalled, cell.expected, cell.list, !cell.list)
		}
	}
}

// Zero max-count bypasses every search mode before invoking either source.
// File listing still enumerates eligible paths.
func TestRgSummaryZeroMaxCount(t *testing.T) {
	cases := []struct {
		argv     []string
		list     bool
		expected rgSummaryResult
	}{
		{argv: []string{"-m0", "--files", "walk"}, list: true, expected: rgSummaryResult{Stdout: "walk/one.txt\n", PrintedFileCount: 1}},
		{argv: []string{"-m0", "--files-without-match", "aa", "zero.txt"}, expected: rgSummaryResult{ExitCode: 1}},
		{argv: []string{"-m0", "-l", "aa", "walk"}, expected: rgSummaryResult{ExitCode: 1}},
		{argv: []string{"-m0", "-co", "aa", "walk"}, expected: rgSummaryResult{ExitCode: 1}},
	}
	for _, cell := range cases {
		args := rgSummaryTestArgs(t, cell.argv)
		listCalled := false
		sources := rgSummarySources{
			List: func(yield func(rgSummaryInput) bool) {
				listCalled = true
				yield(rgSummaryInput{Path: "walk/one.txt"})
			},
			Search: func(func(rgSummaryInput) bool) {
				t.Errorf("%q: invoked the search source", cell.argv)
			},
		}
		result := rgPrintSummary(args, rgSummaryPrintOptions{}, sources)
		if result != cell.expected || listCalled != cell.list {
			t.Errorf("%q: got %+v with list %t, want %+v with list %t",
				cell.argv, result, listCalled, cell.expected, cell.list)
		}
	}
}

// Proves absence only after a completed search and lets -l settle on a hit.
func TestRgSummarySearchDecisions(t *testing.T) {
	sources := rgSummarySources{
		Search: slices.Values([]rgSummaryInput{
			{Path: "unknown.txt"},
			{Path: "walk/one.txt", SelectedLineCount: 1},
			{Path: "zero.txt", SearchOutcome: rgSummarySearchComplete},
		}),
	}
	cases := []struct {
		mode     rgArgsMode
		expected rgSummaryResult
	}{
		{mode: rgArgsModeFilesWithoutMatch, expected: rgSummaryResult{Stdout: "zero.txt\n", PrintedFileCount: 1}},
		{mode: rgArgsModeFilesWithMatches, expected: rgSummaryResult{Stdout: "walk/one.txt\n", PrintedFileCount: 1}},
		{mode: rgArgsModeCount, expected: rgSummaryResult{ExitCode: 1}},
	}
	for _, cell := range cases {
		args := &rgArgs{Mode: cell.mode}
		if result := rgPrintSummary(args, rgSummaryPrintOptions{}, sources); result != cell.expected {
			t.Errorf("mode %d: got %+v, want %+v", cell.mode, result, cell.expected)
		}
	}
}

// A walked binary can affect status even when every summary printer omits it.
// An explicit path or a hit settled before a late NUL uses the usual selection.
func TestRgSummaryReferenceBinaryDecisions(t *testing.T) {
	earlyQuit := rgSummaryInput{Path: "matching/data", SearchOutcome: rgSummarySearchBinaryQuit}
	lateQuit := rgSummaryInput{
		Path: "late/data", SearchOutcome: rgSummarySearchBinaryQuit, SelectedLineCount: 1, OccurrenceCount: 1,
	}
	explicitNonmatch := rgSummaryInput{Path: "empty/data", SearchOutcome: rgSummarySearchComplete}
	explicitMatch := rgSummaryInput{
		Path: "late/data", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1, OccurrenceCount: 1,
	}
	cases := []struct {
		argv     []string
		input    rgSummaryInput
		expected rgSummaryResult
	}{
		{argv: []string{"--files-without-match", "zz", "matching"}, input: earlyQuit},
		{argv: []string{"--files-without-match", "zz", "late"}, input: lateQuit},
		{argv: []string{"-l", "zz", "matching"}, input: earlyQuit, expected: rgSummaryResult{ExitCode: 1}},
		{argv: []string{"-l", "zz", "late"}, input: lateQuit, expected: rgSummaryResult{Stdout: "late/data\n", PrintedFileCount: 1}},
		{argv: []string{"-c", "zz", "late"}, input: lateQuit, expected: rgSummaryResult{ExitCode: 1}},
		{argv: []string{"-co", "zz", "late"}, input: lateQuit, expected: rgSummaryResult{ExitCode: 1}},
		{argv: []string{"--files-without-match", "zz", "empty/data"}, input: explicitNonmatch, expected: rgSummaryResult{Stdout: "empty/data\n", PrintedFileCount: 1}},
		{argv: []string{"-co", "zz", "late/data"}, input: explicitMatch, expected: rgSummaryResult{Stdout: "1\n", PrintedFileCount: 1, PrintedMatchCount: 1}},
	}
	for _, cell := range cases {
		args := rgSummaryTestArgs(t, cell.argv)
		sources := rgSummarySources{Search: slices.Values([]rgSummaryInput{cell.input})}
		if result := rgPrintSummary(args, rgSummaryPrintOptions{}, sources); result != cell.expected {
			t.Errorf("%q: got %+v, want %+v", cell.argv, result, cell.expected)
		}
	}
}

// Diagnostic bytes and status have independent effects, including when a
// diagnostic has been suppressed or only warns.
func TestRgSummaryPipeDiagnostics(t *testing.T) {
	args := rgSummaryTestArgs(t, []string{"-c", "aa", "walk/one.txt", "missing"})
	match := rgSummaryInput{Path: "walk/one.txt", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1}
	const missing = "rg: missing: No such file or directory (os error 2)\n"
	const warning = "rg: warning\n  detail\n"
	cases := []struct {
		name       string
		inputs     []rgSummaryInput
		expected   rgSummaryResult
		statusLine string
	}{
		{
			name:       "visible error after a result",
			inputs:     []rgSummaryInput{match, {Diagnostic: rgSummaryDiagnostic{Stderr: missing, IsError: true}}},
			expected:   rgSummaryResult{Stdout: "walk/one.txt:1\n", Stderr: missing, ExitCode: 2, PrintedFileCount: 1, PrintedMatchCount: 1},
			statusLine: "exit 2\n",
		},
		{
			name:       "suppressed error before a result",
			inputs:     []rgSummaryInput{{Diagnostic: rgSummaryDiagnostic{IsError: true}}, match},
			expected:   rgSummaryResult{Stdout: "walk/one.txt:1\n", ExitCode: 2, PrintedFileCount: 1, PrintedMatchCount: 1},
			statusLine: "exit 2\n",
		},
		{
			name:     "warning with a result",
			inputs:   []rgSummaryInput{{Diagnostic: rgSummaryDiagnostic{Stderr: warning}}, match},
			expected: rgSummaryResult{Stdout: "walk/one.txt:1\n", Stderr: warning, PrintedFileCount: 1, PrintedMatchCount: 1},
		},
		{
			name:       "warning without a result",
			inputs:     []rgSummaryInput{{Diagnostic: rgSummaryDiagnostic{Stderr: warning}}},
			expected:   rgSummaryResult{Stderr: warning, ExitCode: 1},
			statusLine: "exit 1 (no match)\n",
		},
		{
			name:       "stderr retains diagnostic order",
			inputs:     []rgSummaryInput{{Diagnostic: rgSummaryDiagnostic{Stderr: warning}}, {Diagnostic: rgSummaryDiagnostic{Stderr: missing, IsError: true}}},
			expected:   rgSummaryResult{Stderr: warning + missing, ExitCode: 2},
			statusLine: "exit 2\n",
		},
	}
	for _, cell := range cases {
		sources := rgSummarySources{Search: slices.Values(cell.inputs)}
		result := rgPrintSummary(args, rgSummaryPrintOptions{PrefixCountPath: true}, sources)
		if result != cell.expected || result.statusLine() != cell.statusLine {
			t.Errorf("%s: got %+v with status line %q, want %+v with status line %q",
				cell.name, result, result.statusLine(), cell.expected, cell.statusLine)
		}
	}
}

// A byte cap admits exact records and stops the source without looking ahead
// when full, including paths with embedded newlines or bytes outside UTF-8.
func TestRgSummaryOutputBudget(t *testing.T) {
	const firstPath = "a\né\xff"
	const secondPath = "b"
	const firstOutput = firstPath + "\n"
	first := rgSummaryInput{Path: firstPath}
	second := rgSummaryInput{Path: secondPath}
	third := rgSummaryInput{Path: "c"}
	exact := uint64(len(firstOutput))
	under := exact - 1
	zero := uint64(0)
	cases := []struct {
		name         string
		inputs       []rgSummaryInput
		options      rgSummaryPrintOptions
		visitedCount int
		expected     rgSummaryResult
	}{
		{
			name: "exact result cap and complete source", inputs: []rgSummaryInput{first},
			options: rgSummaryPrintOptions{MaxResultByteCount: &exact}, visitedCount: 1,
			expected: rgSummaryResult{Stdout: firstOutput, ResultCapStop: rgSummaryCapExhausted, PrintedFileCount: 1},
		},
		{
			name: "next path is untouched at exact exhaustion", inputs: []rgSummaryInput{first, second, third},
			options: rgSummaryPrintOptions{MaxResultByteCount: &exact}, visitedCount: 1,
			expected: rgSummaryResult{Stdout: firstOutput, ResultCapStop: rgSummaryCapExhausted, PrintedFileCount: 1},
		},
		{
			name: "first path is larger than the result cap", inputs: []rgSummaryInput{first, second},
			options: rgSummaryPrintOptions{MaxResultByteCount: &under}, visitedCount: 1,
			expected: rgSummaryResult{ResultCapStop: rgSummaryCapOverflow},
		},
		{
			name: "zero result bytes", inputs: []rgSummaryInput{first, second},
			options: rgSummaryPrintOptions{MaxResultByteCount: &zero}, visitedCount: 0,
			expected: rgSummaryResult{ExitCode: 1, ResultCapStop: rgSummaryCapExhausted},
		},
	}
	args := &rgArgs{Mode: rgArgsModeFiles}
	for _, cell := range cases {
		listCalled := false
		visitedCount := 0
		sources := rgSummarySources{
			List: func(yield func(rgSummaryInput) bool) {
				listCalled = true
				for _, input := range cell.inputs {
					visitedCount++
					if !yield(input) {
						return
					}
				}
			},
		}
		result := rgPrintSummary(args, cell.options, sources)
		wantListCall := cell.visitedCount > 0
		if result != cell.expected || visitedCount != cell.visitedCount || listCalled != wantListCall {
			t.Errorf("%s: got %+v after %d inputs with listing %t, want %+v after %d inputs with listing %t",
				cell.name, result, visitedCount, listCalled, cell.expected, cell.visitedCount, wantListCall)
		}
	}
}

// Count rows account for every byte and only add emitted counts to the total.
// Exact exhaustion stops before searching another file, even a nonmatch.
func TestRgSummaryCountBudget(t *testing.T) {
	const lineOutput = "a:12\nb:2\n"
	const occurrenceOutput = "a:15\nb:3\n"
	exact := uint64(len(lineOutput))
	cases := []struct {
		name         string
		onlyMatching bool
		byteCount    uint64
		visitedCount int
		expected     rgSummaryResult
	}{
		{
			name: "exact lines", byteCount: exact, visitedCount: 2,
			expected: rgSummaryResult{Stdout: lineOutput, ResultCapStop: rgSummaryCapExhausted, PrintedFileCount: 2, PrintedMatchCount: 14},
		},
		{
			name: "exact occurrences", onlyMatching: true, byteCount: exact, visitedCount: 2,
			expected: rgSummaryResult{Stdout: occurrenceOutput, ResultCapStop: rgSummaryCapExhausted, PrintedFileCount: 2, PrintedMatchCount: 18},
		},
		{
			name: "one occurrence row refused", onlyMatching: true, byteCount: exact - 1, visitedCount: 2,
			expected: rgSummaryResult{Stdout: "a:15\n", ResultCapStop: rgSummaryCapOverflow, PrintedFileCount: 1, PrintedMatchCount: 15},
		},
		{
			name: "zero before search", byteCount: 0, visitedCount: 0,
			expected: rgSummaryResult{ExitCode: 1, ResultCapStop: rgSummaryCapExhausted},
		},
	}
	inputs := []rgSummaryInput{
		{Path: "a", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 12, OccurrenceCount: 15},
		{Path: "b", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 2, OccurrenceCount: 3},
		{Path: "c", SearchOutcome: rgSummarySearchComplete},
	}
	for _, cell := range cases {
		args := &rgArgs{Mode: rgArgsModeCount, OnlyMatching: cell.onlyMatching}
		searchCalled := false
		visitedCount := 0
		sources := rgSummarySources{
			Search: func(yield func(rgSummaryInput) bool) {
				searchCalled = true
				for _, input := range inputs {
					visitedCount++
					if !yield(input) {
						return
					}
				}
			},
		}
		options := rgSummaryPrintOptions{PrefixCountPath: true, MaxResultByteCount: &cell.byteCount}
		result := rgPrintSummary(args, options, sources)
		wantSearchCall := cell.visitedCount > 0
		if result != cell.expected || visitedCount != cell.visitedCount || searchCalled != wantSearchCall {
			t.Errorf("%s: got %+v after %d inputs with search %t, want %+v after %d inputs with search %t",
				cell.name, result, visitedCount, searchCalled, cell.expected, cell.visitedCount, wantSearchCall)
		}
	}
}

// An aggregate that exceeds uint64 retains each exact output row and exposes
// its lower bound for callers composing a notice.
func TestRgSummaryPrintedCountOverflow(t *testing.T) {
	args := &rgArgs{Mode: rgArgsModeCount}
	sources := rgSummarySources{
		Search: slices.Values([]rgSummaryInput{
			{Path: "a", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: math.MaxUint64},
			{Path: "b", SearchOutcome: rgSummarySearchComplete, SelectedLineCount: 1},
		}),
	}
	expected := rgSummaryResult{
		Stdout: "a:18446744073709551615\nb:1\n", PrintedFileCount: 2,
		PrintedMatchCount: math.MaxUint64, PrintedMatchCountOverflow: true,
	}
	if result := rgPrintSummary(args, rgSummaryPrintOptions{PrefixCountPath: true}, sources); result != expected {
		t.Errorf("got %+v, want %+v", result, expected)
	}
}

// Stderr shares the cap with stdout and admits diagnostics whole. An observed
// error still wins when its rendered text would exceed the cap.
func TestRgSummaryDiagnosticBudget(t *testing.T) {
	const path = "a\n"
	const diagnostic = "rg: missing\n  detail\n"
	exact := uint64(len(path) + len(diagnostic))
	args := &rgArgs{Mode: rgArgsModeFiles}
	inputs := []rgSummaryInput{
		{Path: "a"},
		{Diagnostic: rgSummaryDiagnostic{Stderr: diagnostic, IsError: true}},
		{Path: "b"},
	}
	cases := []struct {
		name         string
		byteCount    uint64
		visitedCount int
		expected     rgSummaryResult
	}{
		{
			name: "exact combined stdout and stderr", byteCount: exact, visitedCount: 2,
			expected: rgSummaryResult{Stdout: path, Stderr: diagnostic, ExitCode: 2, ResultCapStop: rgSummaryCapExhausted, PrintedFileCount: 1},
		},
		{
			name: "oversized diagnostic", byteCount: exact - 1, visitedCount: 2,
			expected: rgSummaryResult{Stdout: path, ExitCode: 2, ResultCapStop: rgSummaryCapOverflow, PrintedFileCount: 1},
		},
		{
			name: "exhausted before diagnostic is seen", byteCount: uint64(len(path)), visitedCount: 1,
			expected: rgSummaryResult{Stdout: path, ResultCapStop: rgSummaryCapExhausted, PrintedFileCount: 1},
		},
	}
	for _, cell := range cases {
		visitedCount := 0
		sources := rgSummarySources{
			List: func(yield func(rgSummaryInput) bool) {
				for _, input := range inputs {
					visitedCount++
					if !yield(input) {
						return
					}
				}
			},
		}
		result := rgPrintSummary(args, rgSummaryPrintOptions{MaxResultByteCount: &cell.byteCount}, sources)
		if result != cell.expected || visitedCount != cell.visitedCount {
			t.Errorf("%s: got %+v after %d inputs, want %+v after %d inputs",
				cell.name, result, visitedCount, cell.expected, cell.visitedCount)
		}
	}
}
