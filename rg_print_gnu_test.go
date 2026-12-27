//go:build !ios_extension

// GNU grep 3.12's pipe behavior from its released source and focused upstream fixtures.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A file already admitted by the caller, in the specified traversal order.
type rgPrintGnuTestFile struct {
	path string
	text string
}

// Parses the production GNU words and compiles their pattern with the shared matcher.
func rgPrintGnuTestOutput(t *testing.T, ctx context.Context, flags []string, pattern string, paths []string, contextRequested bool, visit func(rgPrintGnuRecord) rgPrintLineDecision) *rgPrintGnuOutput {
	t.Helper()
	argv := append(slices.Clone(flags), "--", pattern)
	args, err := rgParseGnuArgs(append(argv, paths...), defaultRgArgsSettings())
	if err != nil {
		t.Fatal(err)
	}
	return rgPrintGnuTestProgram(t, ctx, args, []string{args.PatternSources[0].Value}, contextRequested, visit)
}

// Supplies resolved pattern operands and preserves GNU's before-compilation early exit.
func rgPrintGnuTestProgram(t *testing.T, ctx context.Context, args *rgGnuArgs, patterns []string, contextRequested bool, visit func(rgPrintGnuRecord) rgPrintLineDecision) *rgPrintGnuOutput {
	t.Helper()
	var program *rgPatternProgram
	if !rgGnuSkipOperands(args, patterns) {
		var err error
		program, err = rgCompileGnuPatterns(ctx, patterns, rgGnuPatternOptions{
			Mode: args.PatternMode, IgnoreCase: args.Case == rgArgsCaseInsensitive, WholeWord: args.WordRegexp, WholeLine: args.WholeLine,
		}, defaultRgPatternSettings(), defaultRgGnuSettings())
		if err != nil {
			t.Fatal(err)
		}
	}
	return newRgPrintGnuOutput(ctx, args, patterns, program, contextRequested, defaultRgGnuSettings(), func(text []byte) ([]byte, error) { return text, nil }, visit)
}

// Checks all rendered bytes and the per-file counts and independently checks each record's byte cost.
func rgPrintGnuCheck(t *testing.T, flags []string, pattern string, inputs []rgPrintGnuTestFile, contextRequested bool, want string, wantCount []uint64, wantStatus int) rgPrintLineCounts {
	t.Helper()
	paths := make([]string, 0, len(inputs))
	for _, file := range inputs {
		paths = append(paths, file.path)
	}
	var stdout []byte
	output := rgPrintGnuTestOutput(t, t.Context(), flags, pattern, paths, contextRequested, func(record rgPrintGnuRecord) rgPrintLineDecision {
		before := len(stdout)
		stdout = record.appendTo(stdout)
		if uint64(len(stdout)-before) != record.byteCount() {
			t.Errorf("record %+v used %d bytes, claimed %d", record, len(stdout)-before, record.byteCount())
		}
		return rgPrintLineAccept
	})
	var counts []uint64
	for _, file := range inputs {
		if !output.continuing() {
			break
		}
		count, err := output.printFile([]byte(file.text), rgPrintLineOptions{Path: file.path, PrefixPath: len(inputs) > 1})
		if err != nil {
			t.Fatal(err)
		}
		counts = append(counts, count)
	}
	if string(stdout) != want || !slices.Equal(counts, wantCount) || output.exitCode(false) != wantStatus {
		t.Fatalf("%q pattern %q: stdout %q, want %q; counts %v, want %v; status %d, want %d",
			flags, pattern, stdout, want, counts, wantCount, output.exitCode(false), wantStatus)
	}
	return output.counts
}

// GNU orders filename, record number and original byte offset regardless of flag order.
func TestRgPrintGnuPrefixAndRecordBytes(t *testing.T) {
	input := []rgPrintGnuTestFile{{path: "notes", text: "é\npre ok\r\nok"}}
	rgPrintGnuCheck(t, []string{"-FbnH"}, "ok", input, false,
		"notes:2:3:pre ok\r\nnotes:3:11:ok\n", []uint64{2}, 0)
	rgPrintGnuCheck(t, []string{"-FHnb", "-h"}, "ok", input, false,
		"2:3:pre ok\r\n3:11:ok\n", []uint64{2}, 0)
	rgPrintGnuCheck(t, []string{"-Fn"}, "ok", input, false, "2:pre ok\r\n3:ok\n", []uint64{2}, 0)
}

// Only the start of each nonempty leftmost-longest span is used for -o byte offsets.
func TestRgPrintGnuOnlyMatchingSpans(t *testing.T) {
	counts := rgPrintGnuCheck(t, []string{"-EonHb"}, "a|aa", []rgPrintGnuTestFile{{path: "a", text: "xaa-a\naa"}}, false,
		"a:1:1:aa\na:1:4:a\na:2:6:aa\n", []uint64{2}, 0)
	if counts.MatchRecordCount != 3 || !counts.Matched {
		t.Fatalf("accepted spans %+v", counts)
	}
	rgPrintGnuCheck(t, []string{"-Eob"}, "a*|b", []rgPrintGnuTestFile{{path: "a", text: "xxb\n"}}, false,
		"2:b\n", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-Eob"}, "^|a+|b$|$", []rgPrintGnuTestFile{{path: "a", text: "xaa-b\n"}}, false,
		"1:aa\n4:b\n", []uint64{1}, 0)
	counts = rgPrintGnuCheck(t, []string{"-om1"}, "$", []rgPrintGnuTestFile{{path: "a", text: "\nx\n"}}, false,
		"", []uint64{1}, 0)
	if counts.MatchRecordCount != 0 || !counts.Matched {
		t.Fatalf("empty selection %+v", counts)
	}
	rgPrintGnuCheck(t, []string{"-Eo", "-C0"}, "^$|hit", []rgPrintGnuTestFile{
		{path: "empty-span", text: "\n"}, {path: "visible-span", text: "hit\n"},
	}, true, "--\nvisible-span:hit\n", []uint64{1, 1}, 0)
}

// Adjacent windows merge, disjoint windows break, and the next file starts a fresh group.
func TestRgPrintGnuContextGroups(t *testing.T) {
	counts := rgPrintGnuCheck(t, []string{"-Fn", "-C1"}, "hit", []rgPrintGnuTestFile{
		{path: "a", text: "pre\nhit\nbetween\nhit\npost\nskip1\nskip2\nbefore\nhit\nend"},
		{path: "b", text: "hit\nfinish\n"},
	}, false, "a-1-pre\na:2:hit\na-3-between\na:4:hit\na-5-post\n--\na-8-before\na:9:hit\na-10-end\n--\nb:1:hit\nb-2-finish\n",
		[]uint64{3, 1}, 0)
	if counts.MatchRecordCount != 4 || counts.ContextRecordCount != 6 || counts.BreakRecordCount != 2 {
		t.Fatalf("context counts %+v", counts)
	}
}

// Explicit zero context still separates nonadjacent records as in upstream tests/context-0.
func TestRgPrintGnuZeroContext(t *testing.T) {
	input := []rgPrintGnuTestFile{{path: "a", text: "hit\ngap\nhit\nhit\n"}}
	rgPrintGnuCheck(t, []string{"-C0"}, "hit", input, true, "hit\n--\nhit\nhit\n", []uint64{3}, 0)
	rgPrintGnuCheck(t, nil, "hit", input, false, "hit\nhit\nhit\n", []uint64{3}, 0)
}

// Later hits are context after -m and cannot extend that file's final context window.
func TestRgPrintGnuMaxCountAfterContext(t *testing.T) {
	counts := rgPrintGnuCheck(t, []string{"-FHnb", "-m1", "-A3"}, "hit", []rgPrintGnuTestFile{
		{path: "a", text: "skip\nhit\nhit\nskip\nhit\nlater\n"},
		{path: "b", text: "hit\n"},
	}, false, "a:2:5:hit\na-3-9-hit\na-4-13-skip\na-5-18-hit\n--\nb:1:0:hit\n", []uint64{1, 1}, 0)
	if counts.MatchRecordCount != 2 || counts.ContextRecordCount != 3 || counts.BreakRecordCount != 1 {
		t.Fatalf("quota counts %+v", counts)
	}
}

// With -v -o, the rejected context can yield spans while the selected nonmatch yields none.
func TestRgPrintGnuInvertOnlyMatchingContext(t *testing.T) {
	counts := rgPrintGnuCheck(t, []string{"-FvonHb", "-B1", "-A1", "-m1"}, "hit",
		[]rgPrintGnuTestFile{{path: "a", text: "hit\nother\nhit hit\nnone\n"}}, false,
		"a-1-0-hit\na-3-10-hit\na-3-14-hit\n", []uint64{1}, 0)
	if counts.MatchRecordCount != 0 || counts.ContextRecordCount != 3 || !counts.Matched {
		t.Fatalf("inverted context counts %+v", counts)
	}
	rgPrintGnuCheck(t, []string{"-Fon", "-C1"}, "hit", []rgPrintGnuTestFile{{path: "a", text: "before\nhit\nend\n"}}, false,
		"2:hit\n", []uint64{1}, 0)
}

// NUL data and NUL filename separators operate independently of field and group separators.
func TestRgPrintGnuNullDelimiters(t *testing.T) {
	rgPrintGnuCheck(t, []string{"-EHbnZz", "-C1"}, "^a.b$", []rgPrintGnuTestFile{{path: "f", text: "context\x00a\nb\x00tail"}}, false,
		"f\x001-0-context\x00f\x002:8:a\nb\x00f\x003-12-tail\x00", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-HbnZz", "-C0"}, "hit", []rgPrintGnuTestFile{{path: "f", text: "hit\x00gap\x00hit"}}, true,
		"f\x001:0:hit\x00--\nf\x003:8:hit\x00", []uint64{2}, 0)
	rgPrintGnuCheck(t, []string{"-oz"}, "a[^c]*c", []rgPrintGnuTestFile{{path: "f", text: "abcadc\x00"}}, false,
		"abc\x00adc\x00", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-zn"}, "^$", []rgPrintGnuTestFile{{path: "f", text: "\x00"}}, false,
		"1:\x00", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-zn"}, "^$", []rgPrintGnuTestFile{{path: "f"}}, false, "", []uint64{0}, 1)
}

// Counts use LF and file lists obey -Z. A path printed by -L does not count as a match.
func TestRgPrintGnuSummaryModes(t *testing.T) {
	input := []rgPrintGnuTestFile{{path: "yes", text: "hit\nhit\nother\n"}, {path: "no", text: "none"}}
	rgPrintGnuCheck(t, []string{"-FZHnbcz", "-m1"}, "hit", input, false, "yes\x001\nno\x000\n", []uint64{1, 0}, 0)
	rgPrintGnuCheck(t, []string{"-Fc", "-m1"}, "hit", input, false, "yes:1\nno:0\n", []uint64{1, 0}, 0)
	rgPrintGnuCheck(t, []string{"-Fc", "-m0"}, "hit", input, false, "", nil, 1)
	rgPrintGnuCheck(t, []string{"-FhlZ"}, "hit", input, false, "yes\x00", []uint64{1, 0}, 0)
	rgPrintGnuCheck(t, []string{"-FL"}, "hit", input, false, "no\n", []uint64{1, 0}, 0)
	rgPrintGnuCheck(t, []string{"-FL"}, "hit", input[1:], false, "no\n", []uint64{0}, 1)
	rgPrintGnuCheck(t, []string{"-FLz", "-m0"}, "hit", input, false, "yes\nno\n", []uint64{0, 0}, 1)
	rgPrintGnuCheck(t, []string{"-Fvc", "-m1"}, "hit", input, false, "yes:1\nno:1\n", []uint64{1, 1}, 0)
}

// Zero quota and zero literal keys can exit before offering even an invalid search path.
func TestRgPrintGnuOperandPreflight(t *testing.T) {
	for _, c := range []struct {
		argv     []string
		patterns []string
		offer    bool
		want     string
		status   int
	}{
		{argv: []string{"-c", "-m0", "[", "missing"}, patterns: []string{"["}, status: 1},
		{argv: []string{"-qL", "-m0", "a", "missing"}, patterns: []string{"a"}, status: 1},
		{argv: []string{"-vc", "", "missing"}, patterns: []string{""}, status: 1},
		{argv: []string{"-vc", "-e", "", "-e", "\n", "missing"}, patterns: []string{"", "\n"}, status: 1},
		{argv: []string{"-cxw", "-f", "empty", "missing"}, status: 1},
		{argv: []string{"-vxc", "-f", "empty", "f"}, offer: true, want: "2\n"},
		{argv: []string{"-vxc", "", "f"}, patterns: []string{""}, offer: true, want: "1\n"},
		{argv: []string{"-vc", "a*", "f"}, patterns: []string{"a*"}, offer: true, want: "0\n", status: 1},
		{argv: []string{"-Lv", "", "f"}, patterns: []string{""}, offer: true, want: "f\n", status: 1},
		{argv: []string{"-L", "-m0", "a", "f"}, patterns: []string{"a"}, offer: true, want: "f\n", status: 1},
	} {
		args, err := rgParseGnuArgs(c.argv, defaultRgArgsSettings())
		if err != nil {
			t.Fatal(err)
		}
		var stdout []byte
		output := rgPrintGnuTestProgram(t, t.Context(), args, c.patterns, false, func(record rgPrintGnuRecord) rgPrintLineDecision {
			stdout = record.appendTo(stdout)
			return rgPrintLineAccept
		})
		if offer := output.continuing(); offer != c.offer {
			t.Errorf("%q: first operand offered %v, want %v", c.argv, offer, c.offer)
		} else if offer {
			if _, err := output.printFile([]byte("x\n\n"), rgPrintLineOptions{Path: args.Paths[0]}); err != nil {
				t.Fatal(err)
			}
		}
		if string(stdout) != c.want || output.exitCode(false) != c.status {
			t.Errorf("%q: stdout %q, want %q; status %d, want %d", c.argv, stdout, c.want, output.exitCode(false), c.status)
		}
	}
}

// A binary skip counts as no selection. Text mode keeps binary bytes and leaf file names intact.
func TestRgPrintGnuBinarySkipAndText(t *testing.T) {
	input := []rgPrintGnuTestFile{{path: "bytes", text: "hit\x00data\n"}}
	rgPrintGnuCheck(t, []string{"-c"}, "hit", input, false, "0\n", []uint64{0}, 1)
	rgPrintGnuCheck(t, []string{"-aH"}, "hit", input, false, "bytes:hit\x00data\n", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-aI"}, "hit", input, false, "", []uint64{0}, 1)
}

// A NUL in a later fill affects only commands that reach it. Already emitted stdout stays visible.
func TestRgPrintGnuBinaryLateFill(t *testing.T) {
	input := []rgPrintGnuTestFile{{path: "f", text: "xxx\n" + strings.Repeat("yyy\n", 100000) + "z\n\x00"}}
	for _, flags := range [][]string{nil, {"-I"}} {
		rgPrintGnuCheck(t, flags, "xxx", input, false, "xxx\n", []uint64{0}, 1)
		rgPrintGnuCheck(t, append(slices.Clone(flags), "-m1"), "xxx", input, false, "xxx\n", []uint64{1}, 0)
		rgPrintGnuCheck(t, append(slices.Clone(flags), "-q"), "xxx", input, false, "", []uint64{1}, 0)
	}
	rgPrintGnuCheck(t, []string{"-Ic"}, "xxx", input, false, "0\n", []uint64{0}, 1)
	rgPrintGnuCheck(t, []string{"-Il"}, "xxx", input, false, "f\n", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-Il", "-m1"}, "xxx", input, false, "", []uint64{0}, 1)
	rgPrintGnuCheck(t, []string{"-IL", "-m1"}, "xxx", input, false, "f\n", []uint64{0}, 1)
	rgPrintGnuCheck(t, []string{"-Iq", "-m2"}, "xxx", input, false, "", []uint64{0}, 1)

	// Invalidation is per file, even when the previous file already settled a selection.
	rgPrintGnuCheck(t, []string{"-Ic"}, "xxx", append([]rgPrintGnuTestFile{{path: "earlier", text: "xxx\n"}}, input...), false,
		"earlier:1\nf:0\n", []uint64{1, 0}, 0)
}

// The fill containing a NUL is rejected before inspecting its records, including a record carried into it.
func TestRgPrintGnuBinaryFillFrontier(t *testing.T) {
	probe := rgPrintGnuTestOutput(t, t.Context(), nil, "hit", []string{"f"}, false, nil)
	fill := probe.fillByteCount
	input := []rgPrintGnuTestFile{{path: "f", text: "hit\n\x00"}}
	rgPrintGnuCheck(t, []string{"-m1"}, "hit", input, false, "", []uint64{0}, 1)

	input[0].text = strings.Repeat("y", fill-5) + "\nhit\n" + "\x00after\n"
	rgPrintGnuCheck(t, []string{"-m1"}, "hit", input, false, "hit\n", []uint64{1}, 0)
	rgPrintGnuCheck(t, []string{"-m1", "-A1"}, "hit", input, false, "hit\n", []uint64{0}, 1)

	input[0].text = strings.Repeat("y", fill-2) + "hit\n"
	rgPrintGnuCheck(t, []string{"-obm1"}, "hit", input, false, strconv.Itoa(fill-2)+":hit\n", []uint64{1}, 0)
	input[0].text += "\x00"
	rgPrintGnuCheck(t, []string{"-obm1"}, "hit", input, false, "", []uint64{0}, 1)
}

// Quiet success overrides earlier errors and accepts no output; other errors retain exit 2.
func TestRgPrintGnuStatusAndQuiet(t *testing.T) {
	for _, c := range []struct {
		flags      []string
		wantStatus int
		wantVisit  int
	}{
		{flags: []string{"-qcl"}, wantStatus: 0},
		{flags: []string{"-s"}, wantStatus: 2, wantVisit: 1},
	} {
		visits := 0
		output := rgPrintGnuTestOutput(t, t.Context(), c.flags, "hit", []string{"file"}, false,
			func(rgPrintGnuRecord) rgPrintLineDecision {
				visits++
				return rgPrintLineAccept
			})
		if output.exitCode(true) != 2 || output.exitCode(false) != 1 {
			t.Fatalf("%q status before selection: %d, %d", c.flags, output.exitCode(true), output.exitCode(false))
		}
		count, err := output.printFile([]byte("hit\n"), rgPrintLineOptions{Path: "file"})
		if err != nil || count != 1 || visits != c.wantVisit || output.exitCode(true) != c.wantStatus ||
			output.exitCode(false) != 0 || output.continuing() == output.args.Quiet {
			t.Fatalf("%q count %d, visits %d, status %d, continuing %v, %v",
				c.flags, count, visits, output.exitCode(true), output.continuing(), err)
		}
	}
}

// A finite quiet quota settles per file; an earlier partial selection does not override an input error.
func TestRgPrintGnuQuietWithFiniteQuota(t *testing.T) {
	output := rgPrintGnuTestOutput(t, t.Context(), []string{"-q", "-m2"}, "hit", []string{"one", "another", "two", "missing"}, false,
		func(record rgPrintGnuRecord) rgPrintLineDecision {
			t.Errorf("quiet renderer offered %+v", record)
			return rgPrintLineReject
		})
	for _, path := range []string{"one", "another"} {
		count, err := output.printFile([]byte("hit\nother\n"), rgPrintLineOptions{Path: path, PrefixPath: true})
		if err != nil || count != 1 || !output.continuing() || output.exitCode(true) != 2 || output.exitCode(false) != 0 {
			t.Fatalf("partial %s: count %d, continuing %v, status %d, %v", path, count, output.continuing(), output.exitCode(true), err)
		}
	}
	count, err := output.printFile([]byte("hit\nother\nhit\n"), rgPrintLineOptions{Path: "two", PrefixPath: true})
	if err != nil || count != 2 || output.continuing() || output.exitCode(true) != 0 {
		t.Fatalf("settled: count %d, continuing %v, status %d, %v", count, output.continuing(), output.exitCode(true), err)
	}
	rgPrintGnuCheck(t, []string{"-q", "-m9223372036854775807"}, "hit", []rgPrintGnuTestFile{
		{path: "one", text: "hit\n"}, {path: "later", text: "hit\n"},
	}, false, "", []uint64{1}, 0)
}

// A visitor admits whole records, can stop on exact exhaustion, and can reject a later record.
func TestRgPrintGnuBudgetStopsAtCompleteRecord(t *testing.T) {
	const data = "hit\nhit\nhit\n"
	for _, c := range []struct {
		remaining uint64
		want      string
		offers    int
		selected  uint64
	}{
		{remaining: 5, offers: 1, selected: 1},
		{remaining: 6, want: "p:hit\n", offers: 1, selected: 1},
		{remaining: 7, want: "p:hit\n", offers: 2, selected: 2},
	} {
		remaining := c.remaining
		offers := 0
		var stdout []byte
		output := rgPrintGnuTestOutput(t, t.Context(), []string{"-H"}, "hit", []string{"p"}, false,
			func(record rgPrintGnuRecord) rgPrintLineDecision {
				offers++
				cost := record.byteCount()
				if remaining < cost {
					return rgPrintLineReject
				}
				stdout = record.appendTo(stdout)
				remaining -= cost
				if remaining == 0 {
					return rgPrintLineAcceptAndStop
				}
				return rgPrintLineAccept
			})
		selected, err := output.printFile([]byte(data), rgPrintLineOptions{Path: "p"})
		if err != nil || selected != c.selected || offers != c.offers || string(stdout) != c.want ||
			!output.counts.Stopped || output.continuing() || output.exitCode(false) != 0 {
			t.Errorf("budget %d: %q, offers %d, selections %d, stopped %v, %v",
				c.remaining, stdout, offers, selected, output.counts.Stopped, err)
		}
	}
}

// Cancellation after an accepted span stops further spans and is returned to the caller.
func TestRgPrintGnuCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout []byte
	output := rgPrintGnuTestOutput(t, ctx, []string{"-o"}, "a", []string{"p"}, false,
		func(record rgPrintGnuRecord) rgPrintLineDecision {
			stdout = record.appendTo(stdout)
			cancel()
			return rgPrintLineAccept
		})
	count, err := output.printFile([]byte("aaaa\n"), rgPrintLineOptions{Path: "p"})
	if !errors.Is(err, context.Canceled) || count != 1 || string(stdout) != "a\n" || output.continuing() {
		t.Fatalf("cancelled print: %q, count %d, %v", stdout, count, err)
	}
}

// Counts cancellation checks as a deterministic lower-level witness for NFA byte positions.
type rgPrintGnuCountingContext struct {
	context.Context
	checks int
}

// Preserves ordinary cancellation while counting visits to a byte position.
func (self *rgPrintGnuCountingContext) Err() error {
	self.checks++
	return self.Context.Err()
}

// A nullable alternative with a live failing suffix is visited linearly even when -o never calls the visitor.
func TestRgPrintGnuOnlyMatchingSkipsEmptyRescans(t *testing.T) {
	ctx := &rgPrintGnuCountingContext{Context: t.Context()}
	output := rgPrintGnuTestOutput(t, ctx, []string{"-Eo"}, "a.*z|", []string{"p"}, false,
		func(record rgPrintGnuRecord) rgPrintLineDecision {
			t.Errorf("empty span offered as %+v", record)
			return rgPrintLineReject
		})
	ctx.checks = 0
	const byteCount = 4096
	count, err := output.printFile([]byte(strings.Repeat("a", byteCount)), rgPrintLineOptions{Path: "p"})
	if err != nil || count != 1 || output.exitCode(false) != 0 || output.counts.MatchRecordCount != 0 {
		t.Fatalf("nullable result: selections %d, counts %+v, %v", count, output.counts, err)
	}
	if ctx.checks < byteCount || ctx.checks > 3*byteCount {
		t.Fatalf("checked %d byte positions for %d input bytes", ctx.checks, byteCount)
	}
}
