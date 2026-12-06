//go:build !ios_extension

// Byte fixtures for the matcher-to-printer boundary. The invocation tests in
// FIND-3 also exercise status, traversal, budget and trust.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Compiles the same parsed args used by the ordinary line printer.
func rgTestCompileLinePrinter(t *testing.T, argv []string) (*rgArgs, *rgCompiledPatterns) {
	t.Helper()
	args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
	if err != nil || args == nil || display != rgArgsDisplayNone {
		t.Fatalf("rg %q: parse got args %+v, display %v, error %v", argv, args, display, err)
	}
	compiled, err := rgCompilePatterns(t.Context(), args, defaultRgPatternSettings())
	if err != nil {
		t.Fatalf("rg %q: compile: %v", argv, err)
	}
	return args, compiled
}

// Checks the visitor's reservation size while collecting these small fixtures.
func rgTestAppendLineRecord(t *testing.T, stdout []byte, record rgPrintLineRecord) []byte {
	t.Helper()
	next := record.appendTo(stdout)
	if got := uint64(len(next) - len(stdout)); got != record.byteCount() {
		t.Fatalf("record size %d, appended %d", record.byteCount(), got)
	}
	return next
}

// The ripgrep 15.2.0 ordinary line receipt has SHA-256
// 924fd4c03d1bf31d248584946b7b91732f85784f2bf0f6f75a0bceb9d63329ab.
func TestRgPrintLinesPipeOracle(t *testing.T) {
	const unicode = "\xc3\xa9\n"
	const contextText = "before\naa aa\nafter\nspacer\nother\naa\nend"
	const multi = "before\naa\naa\nafter\n"
	cases := []struct {
		argv         []string
		text         string
		multiline    bool
		stdout       string
		matchCount   uint64
		contextCount uint64
		breakCount   uint64
	}{
		{argv: []string{"-o", "a*", "unicode"}, text: unicode, stdout: "\n\n\n", matchCount: 3},
		{argv: []string{"-Uo", "a*", "unicode"}, text: unicode, stdout: "\n\n\n", matchCount: 3},
		{argv: []string{"-no", "aa", "context"}, text: contextText, stdout: "2:aa\n2:aa\n6:aa\n", matchCount: 3},
		{
			argv: []string{"-nC1", "aa", "context"}, text: contextText,
			stdout:     "1-before\n2:aa aa\n3-after\n--\n5-other\n6:aa\n7-end\n",
			matchCount: 2, contextCount: 4, breakCount: 1,
		},
		{
			argv: []string{"-noC1", "aa", "context"}, text: contextText,
			stdout:     "1-before\n2:aa\n2:aa\n3-after\n--\n5-other\n6:aa\n7-end\n",
			matchCount: 3, contextCount: 4, breakCount: 1,
		},
		{
			argv: []string{"-nvoC1", "aa", "context"}, text: contextText,
			stdout:     "1:before\n2-aa\n2-aa\n3:after\n4:spacer\n5:other\n6-aa\n7:end\n",
			matchCount: 5, contextCount: 3,
		},
		{
			argv: []string{"-no", "^", "context"}, text: contextText,
			stdout: "1:\n2:\n3:\n4:\n5:\n6:\n7:\n", matchCount: 7,
		},
		{argv: []string{"-n", "end", "context"}, text: contextText, stdout: "7:end\n", matchCount: 1},
		{
			argv: []string{"-UnoC1", "aa\naa", "multi"}, text: multi, multiline: true,
			stdout: "1-before\n2:aa\n3:aa\n4-after\n", matchCount: 2, contextCount: 2,
		},
		{
			argv: []string{"-UnC1", "aa\naa", "multi"}, text: multi, multiline: true,
			stdout: "1-before\n2:aa\n3:aa\n4-after\n", matchCount: 2, contextCount: 2,
		},
	}
	for _, c := range cases {
		args, compiled := rgTestCompileLinePrinter(t, c.argv)
		var stdout []byte
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte(c.text),
			rgPrintLineOptions{Multiline: c.multiline}, func(record rgPrintLineRecord) rgPrintLineDecision {
				stdout = rgTestAppendLineRecord(t, stdout, record)
				return rgPrintLineAccept
			})
		wantCounts := rgPrintLineCounts{
			MatchRecordCount: c.matchCount, ContextRecordCount: c.contextCount,
			BreakRecordCount: c.breakCount, Matched: true,
		}
		if err != nil || string(stdout) != c.stdout || counts != wantCounts {
			t.Errorf("rg %q = (%q, %+v, %v), want (%q, %+v, nil)", c.argv, stdout, counts, err, c.stdout, wantCounts)
		}
	}
}

// The ripgrep 15.2.0 fixed after-context receipt has SHA-256
// be33792e2a389a3a232490ac86818619b0f51d9b8005f549040fd2db90c9e92d.
func TestRgPrintLinesLimitContextOracle(t *testing.T) {
	const lines = "head\naa a\naa b\nother\naa outside\ntail\n"
	const negated = "aa head\none\naa a\naa b\ntwo outside\n"
	cases := []struct {
		argv         []string
		text         string
		stdout       string
		matchCount   uint64
		contextCount uint64
	}{
		{
			argv: []string{"-nm1", "-A2", "aa", "lines"}, text: lines,
			stdout: "2:aa a\n3:aa b\n4-other\n", matchCount: 2, contextCount: 1,
		},
		{
			argv: []string{"-nom1", "-A2", "aa", "lines"}, text: lines,
			stdout: "2:aa\n3:aa\n4-other\n", matchCount: 2, contextCount: 1,
		},
		{
			argv: []string{"-nvm1", "-C2", "aa", "negated"}, text: negated,
			stdout: "1-aa head\n2:one\n3-aa a\n4-aa b\n", matchCount: 1, contextCount: 3,
		},
		{
			argv: []string{"-nvom1", "-C2", "aa", "negated"}, text: negated,
			stdout: "1-aa\n2:one\n3-aa\n4-aa\n", matchCount: 1, contextCount: 3,
		},
	}
	for _, c := range cases {
		args, compiled := rgTestCompileLinePrinter(t, c.argv)
		var stdout []byte
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte(c.text),
			rgPrintLineOptions{}, func(record rgPrintLineRecord) rgPrintLineDecision {
				stdout = rgTestAppendLineRecord(t, stdout, record)
				return rgPrintLineAccept
			})
		wantCounts := rgPrintLineCounts{Matched: true, MatchRecordCount: c.matchCount, ContextRecordCount: c.contextCount}
		if err != nil || string(stdout) != c.stdout || counts != wantCounts {
			t.Errorf("rg %q = (%q, %+v, %v), want (%q, %+v, nil)", c.argv, stdout, counts, err, c.stdout, wantCounts)
		}
	}
}

// The printer can find additional matching text in a line selected before
// the limit. The ripgrep 15.2.0 receipt has SHA-256
// d7e39da9022e42ffd26bb67238fad3a9b6f29d2615205e6ff16c678158730fb8.
func TestRgPrintLinesMultilineLimitedRange(t *testing.T) {
	const text = "x a\nb\n"
	cases := []struct {
		flag       string
		stdout     string
		matchCount uint64
	}{
		{flag: "-Unm1", stdout: "1:x a\n", matchCount: 1},
		{flag: "-Unm2", stdout: "1:x a\n2:b\n", matchCount: 2},
		{flag: "-Unom1", stdout: "1:x\n1:a\n", matchCount: 2},
		{flag: "-Unom2", stdout: "1:x\n1:a\n2:b\n", matchCount: 3},
	}
	for _, c := range cases {
		args, compiled := rgTestCompileLinePrinter(t, []string{c.flag, "x|a\nb", "input"})
		var stdout []byte
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte(text), rgPrintLineOptions{Multiline: true},
			func(record rgPrintLineRecord) rgPrintLineDecision {
				stdout = rgTestAppendLineRecord(t, stdout, record)
				return rgPrintLineAccept
			})
		wantCounts := rgPrintLineCounts{Matched: true, MatchRecordCount: c.matchCount}
		if err != nil || string(stdout) != c.stdout || counts != wantCounts {
			t.Errorf("rg %s = (%q, %+v, %v), want (%q, %+v, nil)", c.flag, stdout, counts, err, c.stdout, wantCounts)
		}
	}
}

// Path and line fields use the record kind's separator. Matching and context
// bytes retain CR and invalid UTF-8. The last unterminated line gains one LF.
func TestRgPrintLinesPathAndBytes(t *testing.T) {
	args, compiled := rgTestCompileLinePrinter(t, []string{"-nB1", "hit"})
	text := []byte("skip\nfirst\r\nhit\xff\r\nbridge\nhit\nunused\nlast\nhit end")
	options := rgPrintLineOptions{Path: "dir/file", PrefixPath: true}
	var stdout []byte
	counts, err := rgPrintLines(t.Context(), args, compiled, text, options, func(record rgPrintLineRecord) rgPrintLineDecision {
		stdout = rgTestAppendLineRecord(t, stdout, record)
		return rgPrintLineAccept
	})
	want := "dir/file-2-first\r\ndir/file:3:hit\xff\r\ndir/file-4-bridge\ndir/file:5:hit\n--\ndir/file-7-last\ndir/file:8:hit end\n"
	wantCounts := rgPrintLineCounts{Matched: true, MatchRecordCount: 3, ContextRecordCount: 3, BreakRecordCount: 1}
	if err != nil || string(stdout) != want || counts != wantCounts {
		t.Fatalf("rg -nB1 = (%q, %+v, %v), want (%q, %+v, nil)", stdout, counts, err, want, wantCounts)
	}
}

// True multiline -o can select text containing only a line terminator. It
// still reports a match even though it has no printable fragment.
func TestRgPrintLinesMultilineNewlineOnly(t *testing.T) {
	args, compiled := rgTestCompileLinePrinter(t, []string{"-Uno", "\\n"})
	counts, err := rgPrintLines(t.Context(), args, compiled, []byte("one\ntwo\n"),
		rgPrintLineOptions{Multiline: true}, func(rgPrintLineRecord) rgPrintLineDecision {
			t.Error("newline-only multiline match emitted a record")
			return rgPrintLineReject
		})
	if err != nil || counts != (rgPrintLineCounts{Matched: true}) {
		t.Fatalf("rg -Uno returned (%+v, %v), want only a match observation", counts, err)
	}
}

// A span at the end of an unterminated line lies outside the printer's match
// range. The selected line prints in full when that was its only match.
func TestRgPrintLinesUnterminatedEmptyMatch(t *testing.T) {
	args, compiled := rgTestCompileLinePrinter(t, []string{"-no", "$"})
	var stdout []byte
	counts, err := rgPrintLines(t.Context(), args, compiled, []byte("first\nlast"),
		rgPrintLineOptions{}, func(record rgPrintLineRecord) rgPrintLineDecision {
			stdout = rgTestAppendLineRecord(t, stdout, record)
			return rgPrintLineAccept
		})
	wantCounts := rgPrintLineCounts{Matched: true, MatchRecordCount: 2}
	if err != nil || string(stdout) != "1:\n2:last\n" || counts != wantCounts {
		t.Fatalf("rg -no $ = (%q, %+v, %v), want both selected records", stdout, counts, err)
	}
}

// Context is conditional on selection even when the requested window extends
// over the entire file. An explicit zero max count selects nothing.
func TestRgPrintLinesWithoutSelection(t *testing.T) {
	for _, argv := range [][]string{{"-C2", "absent"}, {"-C2", "-m0", "hit"}} {
		args, compiled := rgTestCompileLinePrinter(t, argv)
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte("before\nhit\nafter\n"),
			rgPrintLineOptions{}, func(rgPrintLineRecord) rgPrintLineDecision {
				t.Errorf("rg %q offered a record without selecting a line", argv)
				return rgPrintLineReject
			})
		if err != nil || counts != (rgPrintLineCounts{}) {
			t.Errorf("rg %q = (%+v, %v), want no selection or output", argv, counts, err)
		}
	}
}

// The visitor can refuse or accept its last complete record. Each decision
// prevents any later match or context record from reaching the visitor.
func TestRgPrintLinesVisitorStop(t *testing.T) {
	args, compiled := rgTestCompileLinePrinter(t, []string{"-noA1", "hit"})
	for _, decision := range []rgPrintLineDecision{rgPrintLineAcceptAndStop, rgPrintLineReject} {
		calls := 0
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte("hit hit\ncontext\nhit\n"),
			rgPrintLineOptions{}, func(record rgPrintLineRecord) rgPrintLineDecision {
				calls++
				if record.Text != (rgPatternSpan{Start: 0, End: 3}) || record.LineNumber != 1 || record.byteCount() != 6 {
					t.Errorf("unexpected offered record %+v", record)
				}
				return decision
			})
		wantCounts := rgPrintLineCounts{Matched: true, Stopped: true}
		if decision == rgPrintLineAcceptAndStop {
			wantCounts.MatchRecordCount = 1
		}
		if calls != 1 || err != nil || counts != wantCounts {
			t.Errorf("decision %v: %d visits, counts %+v, error %v", decision, calls, counts, err)
		}
	}
}

// Cancellation from an accepted context record stops the fixed trailing
// window and returns the context error alongside counts already accepted.
func TestRgPrintLinesCancellation(t *testing.T) {
	args, compiled := rgTestCompileLinePrinter(t, []string{"-nm1", "-A3", "hit"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout []byte
	counts, err := rgPrintLines(ctx, args, compiled, []byte("hit\nafter\nhit\nother\n"),
		rgPrintLineOptions{}, func(record rgPrintLineRecord) rgPrintLineDecision {
			stdout = rgTestAppendLineRecord(t, stdout, record)
			if record.Kind == rgPrintLineContext {
				cancel()
			}
			return rgPrintLineAccept
		})
	wantCounts := rgPrintLineCounts{Matched: true, MatchRecordCount: 1, ContextRecordCount: 1}
	if !errors.Is(err, context.Canceled) || string(stdout) != "1:hit\n2-after\n" || counts != wantCounts {
		t.Fatalf("canceled rg = (%q, %+v, %v), want one match and one context record", stdout, counts, err)
	}
}

// Cancels at a deterministic search checkpoint after the first two short lines.
type rgPrintLineTestScanContext struct {
	context.Context
	cancel     context.CancelFunc
	checksLeft int
}

// The matcher checks the context as it advances through input bytes.
func (self *rgPrintLineTestScanContext) Err() error {
	self.checksLeft--
	if self.checksLeft == 0 {
		self.cancel()
	}
	return self.Context.Err()
}

// The after-context record must reach the visitor before the search advances
// through the no-match tail. It can exhaust the budget or survive cancellation.
func TestRgPrintLinesAfterContextBeforeTail(t *testing.T) {
	cases := []struct {
		argv         []string
		multiline    bool
		stdout       string
		contextCount uint64
	}{
		{argv: []string{"-nA1", "hit"}, stdout: "1:hit\n2-context\n", contextCount: 1},
		{argv: []string{"-UnA1", "hit|\nq"}, multiline: true, stdout: "1:hit\n2-context\n", contextCount: 1},
		{argv: []string{"-UnoA1", "hit|\nq"}, multiline: true, stdout: "1:hit\n2-context\n", contextCount: 1},
		{argv: []string{"-Uno", "hit|\nq"}, multiline: true, stdout: "1:hit\n"},
	}
	text := []byte("hit\ncontext\n" + strings.Repeat("x", 16*1024))
	for _, c := range cases {
		args, compiled := rgTestCompileLinePrinter(t, c.argv)
		for _, useExactCap := range []bool{true, false} {
			ctx, cancel := context.WithCancel(t.Context())
			scanCtx := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
			var stdout []byte
			counts, err := rgPrintLines(scanCtx, args, compiled, text, rgPrintLineOptions{Multiline: c.multiline},
				func(record rgPrintLineRecord) rgPrintLineDecision {
					if useExactCap && uint64(len(c.stdout))-uint64(len(stdout)) < record.byteCount() {
						return rgPrintLineReject
					}
					stdout = rgTestAppendLineRecord(t, stdout, record)
					if useExactCap && len(stdout) == len(c.stdout) {
						return rgPrintLineAcceptAndStop
					}
					return rgPrintLineAccept
				})
			cancel()
			wantCounts := rgPrintLineCounts{
				Matched: true, Stopped: useExactCap, MatchRecordCount: 1, ContextRecordCount: c.contextCount,
			}
			var wantErr error
			if !useExactCap {
				wantErr = context.Canceled
			}
			if !errors.Is(err, wantErr) || string(stdout) != c.stdout || counts != wantCounts {
				t.Errorf("rg %q exact cap %v: got (%q, %+v, %v), want (%q, %+v, %v)",
					c.argv, useExactCap, stdout, counts, err, c.stdout, wantCounts, wantErr)
			}
		}
	}
}

// The producer can spend two quota units on one multiline selection. The
// printer uses that exhausted state to classify only the fixed after window.
// The ripgrep 15.2.0 receipt has SHA-256
// 9ec8ecc5db27f2fc677ebd9985470a5753e655dc844fdec64b4fd98bf403910d.
func TestRgPrintLinesMultilineQuotaFromProducer(t *testing.T) {
	const text = "a a\na\noutside\n"
	cases := []struct {
		flag         string
		stdout       string
		matchCount   uint64
		contextCount uint64
	}{
		{flag: "-Unm1", stdout: "1:a a\n2:a\n", matchCount: 2},
		{flag: "-Unm2", stdout: "1:a a\n2:a\n", matchCount: 2},
		{flag: "-Unm3", stdout: "1:a a\n2:a\n3-outside\n", matchCount: 2, contextCount: 1},
		{flag: "-Unom2", stdout: "1:a\n1:a\n2:a\n", matchCount: 3},
	}
	for _, c := range cases {
		args, compiled := rgTestCompileLinePrinter(t, []string{c.flag, "-A1", "a|\nq", "input"})
		var stdout []byte
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte(text), rgPrintLineOptions{Multiline: true},
			func(record rgPrintLineRecord) rgPrintLineDecision {
				stdout = rgTestAppendLineRecord(t, stdout, record)
				return rgPrintLineAccept
			})
		wantCounts := rgPrintLineCounts{
			Matched: true, MatchRecordCount: c.matchCount, ContextRecordCount: c.contextCount,
		}
		if err != nil || string(stdout) != c.stdout || counts != wantCounts {
			t.Errorf("rg %s -A1 = (%q, %+v, %v), want (%q, %+v, nil)", c.flag, stdout, counts, err, c.stdout, wantCounts)
		}
	}
}

// The printable spans can differ from primary matches because the printer
// searches with a fixed lookahead. The ripgrep 15.2.0 receipt has SHA-256
// 9ec1fd9b7fcd301ea81ae7146c9a9c3e3af7e612ef53302e7af24c0d1171f22d.
func TestRgPrintLinesMultilineLookahead(t *testing.T) {
	args, compiled := rgTestCompileLinePrinter(t, []string{"-Uno", "x|a(?s:.*)Y\\z"})
	for _, repeat := range []int{126, 127, 128, 129} {
		text := []byte("x a\n" + strings.Repeat("q", repeat) + "Y!\n")
		var stdout []byte
		counts, err := rgPrintLines(t.Context(), args, compiled, text, rgPrintLineOptions{Multiline: true},
			func(record rgPrintLineRecord) rgPrintLineDecision {
				stdout = rgTestAppendLineRecord(t, stdout, record)
				return rgPrintLineAccept
			})
		want := "1:x\n"
		wantCounts := rgPrintLineCounts{Matched: true, MatchRecordCount: 1}
		if repeat == 127 {
			want = "1:x\n1:a\n"
			wantCounts.MatchRecordCount = 2
		}
		if err != nil || string(stdout) != want || counts != wantCounts {
			t.Errorf("%d q bytes: got (%q, %+v, %v), want (%q, %+v, nil)", repeat, stdout, counts, err, want, wantCounts)
		}
	}
}

// A raw match limit can leave lines selected by inversion that still have
// printable regex spans. The ripgrep 15.2.0 receipt has SHA-256
// 0b9303c0e64ef91db54e6e3beeab449f57cc05cbed203e95c7b3321909c23b70.
func TestRgPrintLinesInvertedMultilineLookahead(t *testing.T) {
	const text = "x\npre a\nb\n"
	cases := []struct {
		flag       string
		stdout     string
		matchCount uint64
	}{
		{flag: "-Unvom1", stdout: "2:a\n3:b\n", matchCount: 2},
		{flag: "-Unvm1", stdout: "2:pre a\n3:b\n", matchCount: 2},
		{flag: "-Unvom2"},
		{flag: "-Unvo"},
	}
	for _, c := range cases {
		args, compiled := rgTestCompileLinePrinter(t, []string{c.flag, "x|a\nb", "input"})
		var stdout []byte
		counts, err := rgPrintLines(t.Context(), args, compiled, []byte(text), rgPrintLineOptions{Multiline: true},
			func(record rgPrintLineRecord) rgPrintLineDecision {
				stdout = rgTestAppendLineRecord(t, stdout, record)
				return rgPrintLineAccept
			})
		wantCounts := rgPrintLineCounts{Matched: 0 < c.matchCount, MatchRecordCount: c.matchCount}
		if err != nil || string(stdout) != c.stdout || counts != wantCounts {
			t.Errorf("rg %s = (%q, %+v, %v), want (%q, %+v, nil)", c.flag, stdout, counts, err, c.stdout, wantCounts)
		}
	}
}
