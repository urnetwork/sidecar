//go:build !ios_extension

// Source cases for the bundled rg grammar. The search engine conformance suite runs the reference binary.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Requires a search request rather than a display or an argv diagnostic.
func rgTestSearchArgs(t *testing.T, argv []string) *rgArgs {
	t.Helper()
	args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
	if err != nil || args == nil || display != rgArgsDisplayNone {
		t.Fatalf("rg %q: args %+v, display %v, error %v", argv, args, display, err)
	}
	return args
}

// Positionals become patterns or paths only after the mode and explicit patterns are known.
func TestRgArgsPatternsAndPaths(t *testing.T) {
	cases := []struct {
		argv     []string
		patterns []string
		paths    []string
	}{
		{argv: []string{"TODO"}, patterns: []string{"TODO"}},
		{argv: []string{"", "."}, patterns: []string{""}, paths: []string{"."}},
		{argv: []string{"-"}, patterns: []string{"-"}},
		{
			argv:     []string{"fn\\s+parse_\\w+", "ur://fixture/source@topic/pkg", "-n", "file name.go"},
			patterns: []string{"fn\\s+parse_\\w+"}, paths: []string{"ur://fixture/source@topic/pkg", "file name.go"},
		},
		{
			argv:     []string{"src", "-eTODO", "--regexp=FIXME", "--regexp", "-n", "notes.txt"},
			patterns: []string{"TODO", "FIXME", "-n"}, paths: []string{"src", "notes.txt"},
		},
		{
			argv:     []string{"-e", "--", "-e", "", "--", "-h", "--", "-"},
			patterns: []string{"--", ""}, paths: []string{"-h", "--", "-"},
		},
		{
			argv:     []string{"--", "-new", "--hidden", "ur://fixture/source"},
			patterns: []string{"-new"}, paths: []string{"--hidden", "ur://fixture/source"},
		},
		{
			argv:     []string{"-e=", "--", "\xff.txt", ""},
			patterns: []string{""}, paths: []string{"\xff.txt", ""},
		},
		{
			argv:     []string{"-Fe", "$HOME/*.go; echo 'literal'", "*.txt", "$(unused)"},
			patterns: []string{"$HOME/*.go; echo 'literal'"}, paths: []string{"*.txt", "$(unused)"},
		},
		{
			argv:     []string{"-U", "--regexp=\u03b1\n\u03b2", "notes.txt"},
			patterns: []string{"\u03b1\n\u03b2"}, paths: []string{"notes.txt"},
		},
	}
	for _, cell := range cases {
		args := rgTestSearchArgs(t, cell.argv)
		if !slices.Equal(args.Patterns, cell.patterns) || !slices.Equal(args.Paths, cell.paths) {
			t.Errorf("rg %q: patterns %q, paths %q, want %q and %q",
				cell.argv, args.Patterns, args.Paths, cell.patterns, cell.paths)
		}
	}
}

// Each value option ends its short cluster, consuming its suffix or the next word.
func TestRgArgsShortClusters(t *testing.T) {
	argv := []string{"-inFe=-code", "-oUtgo", "-.T", "txt", "-nm=5", "-gw*.go", "src"}
	args := rgTestSearchArgs(t, argv)
	if !args.LineNumber || !args.FixedStrings || !args.OnlyMatching || !args.Multiline || !args.Hidden ||
		args.Case != rgArgsCaseInsensitive || args.WordRegexp || args.MaxCount == nil || *args.MaxCount != 5 {
		t.Errorf("rg %q: args %+v", argv, args)
	}
	if !slices.Equal(args.Patterns, []string{"-code"}) || !slices.Equal(args.Globs, []string{"w*.go"}) ||
		!slices.Equal(args.TypeFilters, []rgArgsTypeFilter{{Name: "go"}, {Name: "txt", Exclude: true}}) ||
		!slices.Equal(args.Paths, []string{"src"}) {
		t.Errorf("rg %q: args %+v", argv, args)
	}

	args = rgTestSearchArgs(t, []string{"-ne==code"})
	if !args.LineNumber || !slices.Equal(args.Patterns, []string{"=code"}) {
		t.Errorf("one attachment delimiter should be stripped: %+v", args)
	}
}

// Long spellings and repeated additive filters carry the same flags and encounter order.
func TestRgArgsMatchingAndFilters(t *testing.T) {
	argv := []string{
		"--regexp", "needle", "--fixed-strings", "--word-regexp", "--invert-match", "--multiline",
		"--ignore-case", "--smart-case", "--hidden", "--no-ignore", "--line-number", "--only-matching",
		"--glob=*.go", "-g", "!vendor/**", "--glob", "vendor/keep.go", "--type=go", "-Ttxt", "--type-not", "json",
	}
	args := rgTestSearchArgs(t, argv)
	if !args.FixedStrings || !args.WordRegexp || !args.InvertMatch || !args.Multiline ||
		!args.LineNumber || !args.OnlyMatching || !args.Hidden || !args.NoIgnore ||
		args.Case != rgArgsCaseSmart {
		t.Errorf("rg %q: args %+v", argv, args)
	}
	if !slices.Equal(args.Globs, []string{"*.go", "!vendor/**", "vendor/keep.go"}) ||
		!slices.Equal(args.TypeFilters, []rgArgsTypeFilter{
			{Name: "go"}, {Name: "txt", Exclude: true}, {Name: "json", Exclude: true},
		}) {
		t.Errorf("rg %q: args %+v", argv, args)
	}

	if args := rgTestSearchArgs(t, []string{"-Si", "Needle"}); args.Case != rgArgsCaseInsensitive {
		t.Errorf("the last case option should win: %+v", args)
	}
	if args := rgTestSearchArgs(t, []string{"needle"}); args.Case != rgArgsCaseSensitive {
		t.Errorf("expected the default case rule: %+v", args)
	}
}

// Scalar repeats use the last value and -A/-B override their sides of -C independently.
func TestRgArgsNumericAndContext(t *testing.T) {
	cases := []struct {
		argv   []string
		before uint64
		after  uint64
	}{
		{argv: []string{"-C2", "needle"}, before: 2, after: 2},
		{argv: []string{"-A2", "-C1", "needle"}, before: 1, after: 2},
		{argv: []string{"--context", "1", "--after-context=0", "needle"}, before: 1, after: 0},
		{argv: []string{"-B0", "--context=3", "needle"}, before: 0, after: 3},
		{argv: []string{"-C4", "-C", "+2", "-B1", "--before-context", "4", "-A0", "-A=+3", "needle"}, before: 4, after: 3},
	}
	for _, cell := range cases {
		args := rgTestSearchArgs(t, cell.argv)
		if args.BeforeContextLineCount != cell.before || args.AfterContextLineCount != cell.after || args.MaxCount != nil {
			t.Errorf("rg %q: args %+v, want before %d, after %d and no max count", cell.argv, args, cell.before, cell.after)
		}
	}

	args := rgTestSearchArgs(t, []string{"-m3", "--max-count=18446744073709551615", "needle"})
	if args.MaxCount == nil || *args.MaxCount != math.MaxUint64 {
		t.Errorf("expected the full unsigned count on every leg: %+v", args)
	}
	args = rgTestSearchArgs(t, []string{"-m", "3", "-m=0", "needle"})
	if args.MaxCount == nil || *args.MaxCount != 0 {
		t.Errorf("explicit -m0 should differ from an absent count: %+v", args)
	}
}

// A file-listing mode consumes no positional pattern. Other modes still require a pattern.
func TestRgArgsModes(t *testing.T) {
	cases := []struct {
		argv         []string
		mode         rgArgsMode
		patterns     []string
		paths        []string
		onlyMatching bool
	}{
		{argv: []string{"needle"}, mode: rgArgsModeLines, patterns: []string{"needle"}},
		{argv: []string{"-lc", "needle"}, mode: rgArgsModeCount, patterns: []string{"needle"}},
		{argv: []string{"-cl", "needle"}, mode: rgArgsModeFilesWithMatches, patterns: []string{"needle"}},
		{argv: []string{"-co", "needle"}, mode: rgArgsModeCount, patterns: []string{"needle"}, onlyMatching: true},
		{
			argv: []string{"--count", "--files-without-match", "needle", "src"},
			mode: rgArgsModeFilesWithoutMatch, patterns: []string{"needle"}, paths: []string{"src"},
		},
		{
			argv: []string{"--files-without-match", "--files-with-matches", "needle", "src"},
			mode: rgArgsModeFilesWithMatches, patterns: []string{"needle"}, paths: []string{"src"},
		},
		{argv: []string{"--files"}, mode: rgArgsModeFiles},
		{
			argv: []string{"src", "--files", "-e", "[", "--", "-n", "docs"},
			mode: rgArgsModeFiles, paths: []string{"src", "-n", "docs"},
		},
		{
			argv: []string{"--files", "-l", "needle", "src"},
			mode: rgArgsModeFilesWithMatches, patterns: []string{"needle"}, paths: []string{"src"},
		},
		{argv: []string{"-l", "--files", "src"}, mode: rgArgsModeFiles, paths: []string{"src"}},
	}
	for _, cell := range cases {
		args := rgTestSearchArgs(t, cell.argv)
		if args.Mode != cell.mode || args.OnlyMatching != cell.onlyMatching ||
			!slices.Equal(args.Patterns, cell.patterns) || !slices.Equal(args.Paths, cell.paths) {
			t.Errorf("rg %q: args %+v, want mode %v, patterns %q, paths %q, only matching %t",
				cell.argv, args, cell.mode, cell.patterns, cell.paths, cell.onlyMatching)
		}
	}
}

// Help and version complete without a pattern or a path and still honor argv syntax.
func TestRgArgsHelpAndVersion(t *testing.T) {
	const release = "2026.12.5-fixture"
	const version = "ripgrep 15.2.0 (ur rg " + release + ")\n"
	cases := []struct {
		argv    []string
		display rgArgsDisplay
	}{
		{argv: []string{"-h"}, display: rgArgsDisplayShortHelp},
		{argv: []string{"--help"}, display: rgArgsDisplayLongHelp},
		{argv: []string{"-nV"}, display: rgArgsDisplayVersion},
		{argv: []string{"--version"}, display: rgArgsDisplayVersion},
		{argv: []string{"-hV"}, display: rgArgsDisplayVersion},
		{argv: []string{"-Vh"}, display: rgArgsDisplayShortHelp},
		{argv: []string{"--version", "--files", "--help"}, display: rgArgsDisplayLongHelp},
		{argv: []string{"\xff", "-h"}, display: rgArgsDisplayShortHelp},
	}
	for _, cell := range cases {
		args, display, err := rgParseArgs(cell.argv, defaultRgArgsSettings())
		if err != nil || args != nil || display != cell.display {
			t.Errorf("rg %q: args %+v, display %v, error %v", cell.argv, args, display, err)
			continue
		}
		text := display.text(release)
		if !strings.HasPrefix(text, version) || (display == rgArgsDisplayVersion && text != version) {
			t.Errorf("rg %q: unexpected version text %q", cell.argv, text)
		}
		if display == rgArgsDisplayVersion {
			continue
		}
		for _, option := range []string{
			"--regexp=PATTERN", "--files-without-match", "--hidden", "--no-ignore",
			"--ur-max-read=SIZE", "--ur-untrusted=include", "--help", "--version",
		} {
			if !strings.Contains(text, option) {
				t.Errorf("rg %q: help omits %s", cell.argv, option)
			}
		}
		for _, option := range []string{"--json", "--pcre2", "--no-config", "--sort", "--quiet"} {
			if strings.Contains(text, option) {
				t.Errorf("rg %q: help advertises %s", cell.argv, option)
			}
		}
	}
	if rgArgsDisplayShortHelp.text(release) == rgArgsDisplayLongHelp.text(release) {
		t.Error("expected separate short and long help")
	}
}

// The complete help renders match the filtered pinned captures and advertise the live parser flags.
func TestRgArgsHelpReference(t *testing.T) {
	// Both digests include the version line with the fixture release.
	cases := []struct {
		option string
		digest string
	}{
		{option: "-h", digest: "19dcf7beb56107838e1e61e5a165b6955e49c95e6c9d6ec0916bc9e90e14514a"},
		{option: "--help", digest: "60413cc5ee18cca76290aa5914ff360ab8cd37869541d54a5fb2d5ad5154a8e2"},
	}
	optionPattern := regexp.MustCompile("--[a-z][a-z-]+")
	for _, cell := range cases {
		args, display, err := rgParseArgs([]string{cell.option}, defaultRgArgsSettings())
		if err != nil || args != nil || display == rgArgsDisplayNone {
			t.Fatalf("rg %s: args %+v, display %v, error %v", cell.option, args, display, err)
		}
		rendered := display.text("2026.12.5-fixture")
		if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(rendered))); digest != cell.digest {
			t.Errorf("rg %s: help digest %s, want %s", cell.option, digest, cell.digest)
		}
		admittedOptions := make(map[string]bool)
		for _, option := range optionPattern.FindAllString(rendered, -1) {
			if _, ok := rgArgsFlagByName[option]; !ok {
				t.Errorf("rg %s: unexpected option %s", cell.option, option)
			}
			admittedOptions[option] = true
		}
		for _, flag := range rgArgsFlags {
			if !admittedOptions[flag.long] {
				t.Errorf("rg %s: missing option %s", cell.option, flag.long)
			}
		}
	}
}

// Usage errors use status 2 and preserve the actual spelling that failed.
func TestRgArgsUsageErrors(t *testing.T) {
	cases := []struct {
		argv    []string
		flag    string
		message string
	}{
		{message: "rg: ripgrep requires at least one pattern to execute a search"},
		{argv: []string{"--"}, message: "rg: ripgrep requires at least one pattern to execute a search"},
		{argv: []string{"--files-without-match"}, message: "rg: ripgrep requires at least one pattern to execute a search"},
		{argv: []string{"-ne"}, flag: "-e", message: "rg: missing value for flag -e: missing argument for option '-e'"},
		{
			argv: []string{"--help", "--glob"}, flag: "--glob",
			message: "rg: missing value for flag --glob: missing argument for option '--glob'",
		},
		{
			argv: []string{"--line-number=true", "needle"}, flag: "--line-number",
			message: "rg: invalid CLI arguments: unexpected argument for option '--line-number': \"true\"",
		},
		{
			argv: []string{"-in=", "needle"}, flag: "-n",
			message: "rg: invalid CLI arguments: unexpected argument for option '-n': \"\"",
		},
		{
			argv: []string{"-m", "-1", "needle"}, flag: "-m",
			message: "rg: error parsing flag -m: value is not a valid number: invalid digit found in string",
		},
		{
			argv: []string{"-mwrong", "-m1", "needle"}, flag: "-m",
			message: "rg: error parsing flag -m: value is not a valid number: invalid digit found in string",
		},
		{
			argv: []string{"-m+1_0", "needle"}, flag: "-m",
			message: "rg: error parsing flag -m: value is not a valid number: invalid digit found in string",
		},
		{
			argv: []string{"-m", "--help"}, flag: "-m",
			message: "rg: error parsing flag -m: value is not a valid number: invalid digit found in string",
		},
		{
			argv: []string{"--max-count="}, flag: "--max-count",
			message: "rg: error parsing flag --max-count: value is not a valid number: cannot parse integer from empty string",
		},
		{
			argv: []string{"-C18446744073709551616", "needle"}, flag: "-C",
			message: "rg: error parsing flag -C: value is not a valid number: number too large to fit in target type",
		},
		{
			argv: []string{"--regexp", "\xff", "--help"}, flag: "--regexp",
			message: "rg: error parsing flag --regexp: value is not valid UTF-8",
		},
		{argv: []string{"\xff", "src"}, message: "rg: pattern given is not valid UTF-8"},
	}
	for _, cell := range cases {
		args, display, err := rgParseArgs(cell.argv, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || display != rgArgsDisplayNone || !errors.As(err, &diagnostic) ||
			diagnostic.Kind != rgArgsErrorUsage || diagnostic.Flag != cell.flag ||
			diagnostic.Error() != cell.message || diagnostic.ExitCode() != 2 {
			t.Errorf("rg %q: args %+v, display %v, error %v, want %q", cell.argv, args, display, err, cell.message)
		}
	}
}

// Deferred options and permanent refusals have distinct classifications and a live option list.
func TestRgArgsFlagScope(t *testing.T) {
	cases := []struct {
		argv []string
		flag string
		kind rgArgsErrorKind
	}{
		{argv: []string{"--json", "needle"}, flag: "--json", kind: rgArgsErrorDeferred},
		{argv: []string{"-f", "patterns.txt"}, flag: "-f", kind: rgArgsErrorDeferred},
		{argv: []string{"-EUTF-16LE", "needle"}, flag: "-E", kind: rgArgsErrorDeferred},
		{argv: []string{"-L", "needle"}, flag: "-L", kind: rgArgsErrorDeferred},
		{argv: []string{"-r", "text", "needle"}, flag: "-r", kind: rgArgsErrorDeferred},
		{argv: []string{"-N", "needle"}, flag: "-N", kind: rgArgsErrorDeferred},
		{argv: []string{"--engine", "default", "needle"}, flag: "--engine", kind: rgArgsErrorDeferred},
		{argv: []string{"--color=never", "needle"}, flag: "--color", kind: rgArgsErrorDeferred},
		{argv: []string{"--sort", "path", "needle"}, flag: "--sort", kind: rgArgsErrorDeferred},
		{argv: []string{"--sortr=created", "needle"}, flag: "--sortr", kind: rgArgsErrorDeferred},
		{argv: []string{"-nj2", "needle"}, flag: "-j", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--threads=2", "needle"}, flag: "--threads", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--no-config", "needle"}, flag: "--no-config", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--mmap", "needle"}, flag: "--mmap", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--no-mmap", "needle"}, flag: "--no-mmap", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--line-buffered", "needle"}, flag: "--line-buffered", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--block-buffered", "needle"}, flag: "--block-buffered", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--no-messages", "needle"}, flag: "--no-messages", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--no-ignore-messages", "needle"}, flag: "--no-ignore-messages", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--one-file-system", "needle"}, flag: "--one-file-system", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--dfa-size-limit=4M", "needle"}, flag: "--dfa-size-limit", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"--regex-size-limit", "4M", "needle"}, flag: "--regex-size-limit", kind: rgArgsErrorDeferredNoOp},
		{argv: []string{"-nP", "needle"}, flag: "-P", kind: rgArgsErrorUnsupported},
		{argv: []string{"--pcre2", "needle"}, flag: "--pcre2", kind: rgArgsErrorUnsupported},
		{argv: []string{"--engine=pcre2", "needle"}, flag: "--engine", kind: rgArgsErrorUnsupported},
		{argv: []string{"--engine", "auto", "needle"}, flag: "--engine", kind: rgArgsErrorUnsupported},
		{argv: []string{"--pre=fixture-command", "needle"}, flag: "--pre", kind: rgArgsErrorUnsupported},
		{argv: []string{"--pre-glob", "*.txt", "needle"}, flag: "--pre-glob", kind: rgArgsErrorUnsupported},
		{argv: []string{"-z", "needle"}, flag: "-z", kind: rgArgsErrorUnsupported},
		{argv: []string{"--hostname-bin", "fixture-command", "needle"}, flag: "--hostname-bin", kind: rgArgsErrorUnsupported},
		{argv: []string{"--hyperlink-format=fixture-format", "needle"}, flag: "--hyperlink-format", kind: rgArgsErrorUnsupported},
		{argv: []string{"--color=always", "needle"}, flag: "--color", kind: rgArgsErrorUnsupported},
		{argv: []string{"--sort", "accessed", "needle"}, flag: "--sort", kind: rgArgsErrorUnsupported},
		{argv: []string{"--sortr=accessed", "needle"}, flag: "--sortr", kind: rgArgsErrorUnsupported},
		{argv: []string{"--generate=man"}, flag: "--generate", kind: rgArgsErrorUnsupported},
		{argv: []string{"--help", "--debug", "needle"}, flag: "--debug", kind: rgArgsErrorUnsupported},
		{argv: []string{"--trace", "needle"}, flag: "--trace", kind: rgArgsErrorUnsupported},
		{argv: []string{"-R", "needle"}, flag: "-R", kind: rgArgsErrorUnsupported},
		{argv: []string{"--line", "needle"}, flag: "--line", kind: rgArgsErrorUnsupported},
		{argv: []string{"-n\u00e9", "needle"}, flag: "-\u00e9", kind: rgArgsErrorUnsupported},
	}
	for _, cell := range cases {
		args, display, err := rgParseArgs(cell.argv, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || display != rgArgsDisplayNone || !errors.As(err, &diagnostic) ||
			diagnostic.Kind != cell.kind || diagnostic.Flag != cell.flag || diagnostic.ExitCode() != 2 {
			t.Errorf("rg %q: args %+v, display %v, error %v, want flag %q and kind %v",
				cell.argv, args, display, err, cell.flag, cell.kind)
			continue
		}
		prefix := fmt.Sprintf("not supported by ur rg: %s; supported: ", cell.flag)
		supported, ok := strings.CutPrefix(diagnostic.Error(), prefix)
		if !ok || !strings.Contains(supported, "-n, --line-number") ||
			strings.Contains(supported, "--json") || strings.Contains(supported, "--no-config") ||
			strings.Contains(supported, "fixture-command") || strings.Contains(supported, "fixture-format") {
			t.Errorf("rg %q: unexpected diagnostic %q", cell.argv, diagnostic.Error())
		}
	}
}

// Read budget requests and trust opt-in are explicit typed options.
func TestRgArgsReadAndTrust(t *testing.T) {
	args := rgTestSearchArgs(t, []string{
		"--ur-max-read=8M", "needle", "--ur-max-read", "16384K", "--ur-untrusted=include", "--ur-untrusted", "include",
	})
	if args.MaxReadByteCount != 16*1024*1024 || !args.IncludeUntrusted {
		t.Errorf("expected the final budget request and untrusted opt-in: %+v", args)
	}
	args = rgTestSearchArgs(t, []string{"needle", "--", "--ur-untrusted=include", "--ur-max-read=8M"})
	if args.MaxReadByteCount != 0 || args.IncludeUntrusted ||
		!slices.Equal(args.Paths, []string{"--ur-untrusted=include", "--ur-max-read=8M"}) {
		t.Errorf("expected default limits and trust after --: %+v", args)
	}
	for _, size := range []string{"0", "-1", "1KB", "1m", "M", "18446744073709551615K", "18446744073709551616"} {
		argv := []string{"--ur-max-read=" + size, "needle"}
		args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || display != rgArgsDisplayNone || !errors.As(err, &diagnostic) ||
			diagnostic.Flag != "--ur-max-read" || diagnostic.Kind != rgArgsErrorUsage {
			t.Errorf("rg %q: args %+v, display %v, error %v", argv, args, display, err)
		}
	}
	for _, argv := range [][]string{{"--ur-untrusted"}, {"--ur-untrusted=", "needle"}, {"--ur-untrusted=off", "needle"}} {
		args, display, err := rgParseArgs(argv, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || display != rgArgsDisplayNone || !errors.As(err, &diagnostic) ||
			diagnostic.Flag != "--ur-untrusted" || diagnostic.Kind != rgArgsErrorUsage {
			t.Errorf("rg %q: args %+v, display %v, error %v", argv, args, display, err)
		}
	}
}

// Bounds include operands after the terminator and measure bytes, including multibyte patterns.
func TestRgArgsBounds(t *testing.T) {
	settings := rgArgsSettings{MaxArgCount: 3, MaxArgByteCount: 6}
	if args, display, err := rgParseArgs([]string{"-n", "\u03b1", "xy"}, settings); args == nil || display != rgArgsDisplayNone || err != nil {
		t.Fatalf("exact bounds should parse: args %+v, display %v, error %v", args, display, err)
	}
	cases := []struct {
		argv    []string
		message string
	}{
		{argv: []string{"-n", "\u03b1", "xyz"}, message: "rg: arguments exceed 6 bytes"},
		{argv: []string{"-h", "--", "abcde"}, message: "rg: arguments exceed 6 bytes"},
		{argv: []string{"-", "--", "", ""}, message: "rg: too many arguments (maximum 3)"},
		{argv: []string{"-", "--", "x\x00"}, message: "rg: an argument contains a null byte"},
	}
	for _, cell := range cases {
		args, display, err := rgParseArgs(cell.argv, settings)
		var diagnostic *rgArgsError
		if args != nil || display != rgArgsDisplayNone || !errors.As(err, &diagnostic) ||
			diagnostic.Kind != rgArgsErrorUsage || diagnostic.Error() != cell.message || diagnostic.ExitCode() != 2 {
			t.Errorf("rg %q: args %+v, display %v, error %v, want %q", cell.argv, args, display, err, cell.message)
		}
	}
}
