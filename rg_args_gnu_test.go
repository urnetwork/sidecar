//go:build !ios_extension

// Source fixtures for the GNU argv subset, ordered operands, and the Harness-specific boundary.

package sidecar

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// Parses the normal argv input with the shared argument limits.
func rgTestGnuArgs(t *testing.T, argv ...string) *rgGnuArgs {
	t.Helper()
	args, err := rgParseGnuArgs(argv, defaultRgArgsSettings())
	if err != nil || args == nil {
		t.Fatalf("grep %q = %+v, %v", argv, args, err)
	}
	return args
}

// A GNU command carries Claude's hidden, ignore, and binary policy with a required explicit path.
func TestRgGnuArgsClaudeDefaults(t *testing.T) {
	args := rgTestGnuArgs(t, "a\\|b", "./notes.txt")
	if args.PatternMode != rgGnuBasic || args.FixedStrings || !args.Hidden || args.NoIgnore ||
		args.Binary != rgGnuBinarySkip || args.Recursion != rgGnuFilesOnly || args.Filename != rgGnuFilenameAuto ||
		args.Mode != rgArgsModeLines || args.Case != rgArgsCaseSensitive || args.MaxCount != nil ||
		!slices.Equal(args.Paths, []string{"./notes.txt"}) ||
		!slices.Equal(args.PatternSources, []rgGnuPatternSource{{Kind: rgGnuPatternText, Value: "a\\|b"}}) {
		t.Fatalf("unexpected grep defaults: %+v", args)
	}
}

// Mixed inline patterns and pattern-file operands leave the parser in their original
// option order, even when file paths precede the options and the pattern files do not exist.
func TestRgGnuArgsPatternSourceOrder(t *testing.T) {
	args := rgTestGnuArgs(t, "first.txt", "-rnealpha", "--file=example-fixtures/absent-patterns.txt",
		"second.txt", "-e", "--", "-f./-", "--regexp=", "--", "-name", "ur://example/repo")
	want := []rgGnuPatternSource{
		{Kind: rgGnuPatternText, Value: "alpha"},
		{Kind: rgGnuPatternFile, Value: "example-fixtures/absent-patterns.txt"},
		{Kind: rgGnuPatternText, Value: "--"},
		{Kind: rgGnuPatternFile, Value: "./-"},
		{Kind: rgGnuPatternText, Value: ""},
	}
	if !slices.Equal(args.PatternSources, want) || len(args.Patterns) != 0 ||
		!slices.Equal(args.Paths, []string{"first.txt", "second.txt", "-name", "ur://example/repo"}) ||
		args.Recursion != rgGnuRecursive || !args.LineNumber {
		t.Fatalf("unexpected source or path order: %+v", args)
	}
}

// Getopt retains positional order, consumes an entire short value suffix,
// and interprets dash-prefixed words according to their argument position.
func TestRgGnuArgsGetoptOperands(t *testing.T) {
	cases := []struct {
		argv    []string
		pattern string
		paths   []string
	}{
		{argv: []string{"word", "one", "-n", "two", "--", "-three"}, pattern: "word", paths: []string{"one", "two", "-three"}},
		{argv: []string{"--", "-pattern", "./-"}, pattern: "-pattern", paths: []string{"./-"}},
		{argv: []string{"-e=-pattern", "file"}, pattern: "=-pattern", paths: []string{"file"}},
		{argv: []string{"-e", "-P", "file"}, pattern: "-P", paths: []string{"file"}},
		{argv: []string{"-e", "--", "file"}, pattern: "--", paths: []string{"file"}},
		{argv: []string{"--regexp=", "file"}, pattern: "", paths: []string{"file"}},
		{argv: []string{"", " "}, pattern: "", paths: []string{" "}},
		{argv: []string{"-", "file"}, pattern: "-", paths: []string{"file"}},
		{argv: []string{"\xff", "file"}, pattern: "\xff", paths: []string{"file"}},
	}
	for _, c := range cases {
		args := rgTestGnuArgs(t, c.argv...)
		if !slices.Equal(args.PatternSources, []rgGnuPatternSource{{Kind: rgGnuPatternText, Value: c.pattern}}) ||
			!slices.Equal(args.Paths, c.paths) {
			t.Errorf("grep %q = %+v", c.argv, args)
		}
	}
}

// Exact long names take priority over extensions of those names. Unique and
// equivalent-action abbreviations preserve the same requests and value rules.
func TestRgGnuArgsLongOptionResolution(t *testing.T) {
	args := rgTestGnuArgs(t, "--file", "patterns.txt", "--incl=*.go", "--exclude", "*.gen.go", "--null", "dir")
	if !slices.Equal(args.PatternSources, []rgGnuPatternSource{{Kind: rgGnuPatternFile, Value: "patterns.txt"}}) ||
		!slices.Equal(args.PathFilters, []rgGnuPathFilter{{Kind: rgGnuIncludeFile, Glob: "*.go"}, {Kind: rgGnuExcludeFile, Glob: "*.gen.go"}}) ||
		!args.NullFilename || args.NullData {
		t.Fatalf("exact names and unique prefixes = %+v", args)
	}
	args = rgTestGnuArgs(t, "--col=never", "--fixed", "--fixed-regexp", "--fixed-strings", "--recurs", "-e", "word", "dir")
	if args.PatternMode != rgGnuFixed || !args.FixedStrings || args.Recursion != rgGnuRecursive {
		t.Fatalf("equivalent action aliases = %+v", args)
	}
}

// GNU color values accept ASCII case variants across exact names and equivalent prefixes.
func TestRgGnuArgsColorNever(t *testing.T) {
	for _, option := range []string{"--color=NEVER", "--colour=NeVeR", "--col=nEvEr", "--colou=NEvER"} {
		args := rgTestGnuArgs(t, option, "word", "dir")
		if !slices.Equal(args.Paths, []string{"dir"}) {
			t.Errorf("grep %q paths = %q", option, args.Paths)
		}
	}
}

// Abbreviations consider the GNU namespace, including actions outside the tool's subset.
func TestRgGnuArgsLongOptionAmbiguity(t *testing.T) {
	cases := []struct {
		name       string
		candidates []string
	}{
		{name: "--excl", candidates: []string{"--exclude", "--exclude-dir", "--exclude-from"}},
		{name: "--lin", candidates: []string{"--line-buffered", "--line-number", "--line-regexp"}},
		{name: "--nul", candidates: []string{"--null", "--null-data"}},
		{name: "--binar", candidates: []string{"--binary", "--binary-files"}},
	}
	for _, c := range cases {
		args, err := rgParseGnuArgs([]string{c.name, "word", "dir"}, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.Flag != c.name ||
			diagnostic.Kind != rgArgsErrorUsage || diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Error(), "ambiguous") {
			t.Errorf("grep %s = %+v, %v, want an ambiguous usage error", c.name, args, err)
			continue
		}
		for _, candidate := range c.candidates {
			if !strings.Contains(diagnostic.Error(), candidate) {
				t.Errorf("ambiguity for %s omitted %q: %v", c.name, candidate, diagnostic)
			}
		}
	}
}

// Case options take effect in argv order. GNU's case controls do not disable file ignore rules.
func TestRgGnuArgsCaseAliases(t *testing.T) {
	args := rgTestGnuArgs(t, "-y", "--no-ignore-case", "word", "dir")
	if args.Case != rgArgsCaseSensitive || args.NoIgnore {
		t.Fatalf("case reset = %+v", args)
	}
	args = rgTestGnuArgs(t, "--no-ignore-case", "-y", "word", "dir")
	if args.Case != rgArgsCaseInsensitive || args.NoIgnore {
		t.Fatalf("short case alias = %+v", args)
	}
	args = rgTestGnuArgs(t, "-i", "--no-ignore", "word", "dir")
	if args.Case != rgArgsCaseSensitive || args.NoIgnore {
		t.Fatalf("abbreviated case reset = %+v", args)
	}
}

// Sidecar read and trust options require exact names before they can request authority.
func TestRgGnuArgsAuthorityOptionsRequireExactNames(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{name: "--u", value: "include"},
		{name: "--ur", value: "include"},
		{name: "--ur-", value: "include"},
		{name: "--ur-u", value: "include"},
		{name: "--ur-untrust", value: "include"},
		{name: "--ur-m", value: "1K"},
		{name: "--ur-max-rea", value: "1K"},
	}
	for _, c := range cases {
		args, err := rgParseGnuArgs([]string{c.name + "=" + c.value, "word", "dir"}, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.Flag != c.name || diagnostic.Kind != rgArgsErrorUnsupported {
			t.Errorf("abbreviated Sidecar option %s = %+v, %v, want a refusal", c.name, args, err)
		}
	}
	args := rgTestGnuArgs(t, "--ur-untrusted=include", "--ur-max-read=1K", "word", "dir")
	if !args.IncludeUntrusted || args.MaxReadByteCount != 1024 {
		t.Fatalf("exact Sidecar options = %+v", args)
	}
}

// Clustered flags select the GNU prefix, delimiter, and recursion controls independently.
func TestRgGnuArgsClusteredControls(t *testing.T) {
	args := rgTestGnuArgs(t, "-RrhnHvixwobZzs", "pattern", "dir")
	if args.Recursion != rgGnuDereferenceRecursive || args.Filename != rgGnuFilenameShow ||
		args.Case != rgArgsCaseInsensitive || !args.LineNumber || !args.InvertMatch || !args.WholeLine ||
		!args.WordRegexp || !args.OnlyMatching || !args.ByteOffset || !args.NullFilename || !args.NullData ||
		!args.NoMessages || args.Quiet {
		t.Fatalf("clustered controls = %+v", args)
	}

	args = rgTestGnuArgs(t, "--with-filename", "--no-filename", "--byte-offset", "--no-messages",
		"--dereference-recursive", "--recursive", "--null-data", "--null", "--line-number", "--ignore-case", "pattern", "dir")
	if args.Filename != rgGnuFilenameOmit || args.Recursion != rgGnuDereferenceRecursive || !args.ByteOffset ||
		!args.NoMessages || !args.NullData || !args.NullFilename || !args.LineNumber || args.Case != rgArgsCaseInsensitive {
		t.Fatalf("long controls = %+v", args)
	}
}

// The last directory action wins, with -R retaining its link policy for later recursion.
func TestRgGnuArgsDirectoryModes(t *testing.T) {
	modes := []struct {
		argv []string
		mode rgGnuRecursion
	}{
		{argv: []string{"-dread"}, mode: rgGnuFilesOnly},
		{argv: []string{"--directories=skip"}, mode: rgGnuSkipDirectories},
		{argv: []string{"--directories", "recurse"}, mode: rgGnuRecursive},
		{argv: []string{"-r"}, mode: rgGnuRecursive},
		{argv: []string{"-R"}, mode: rgGnuDereferenceRecursive},
	}
	for _, first := range modes {
		for _, second := range modes {
			argv := append(slices.Clone(first.argv), "hit")
			argv = append(argv, second.argv...)
			argv = append(argv, "directory")
			want := second.mode
			if want == rgGnuRecursive && first.mode == rgGnuDereferenceRecursive {
				want = rgGnuDereferenceRecursive
			}
			args := rgTestGnuArgs(t, argv...)
			if args.Recursion != want || !slices.Equal(args.Paths, []string{"directory"}) {
				t.Errorf("grep %q = mode %d and paths %q, want mode %d and path directory", argv, args.Recursion, args.Paths, want)
			}
		}
	}
	for _, c := range []struct {
		options []string
		mode    rgGnuRecursion
	}{
		{options: []string{"-drea"}, mode: rgGnuFilesOnly},
		{options: []string{"--di=rec"}, mode: rgGnuRecursive},
		{options: []string{"--dir", "s"}, mode: rgGnuSkipDirectories},
		{options: []string{"-rdskip"}, mode: rgGnuSkipDirectories},
		{options: []string{"-Rdrec"}, mode: rgGnuDereferenceRecursive},
		{options: []string{"-R", "-d", "read", "-r"}, mode: rgGnuDereferenceRecursive},
		{options: []string{"-R", "-dskip", "--directories=recurse"}, mode: rgGnuDereferenceRecursive},
		{options: []string{"-r", "-dread", "-drec"}, mode: rgGnuRecursive},
	} {
		argv := append(slices.Clone(c.options), "hit", "directory")
		if got := rgTestGnuArgs(t, argv...).Recursion; got != c.mode {
			t.Errorf("grep %q = mode %d, want %d", argv, got, c.mode)
		}
	}
}

// A missing option value is a usage error. GNU's supplied action matcher handles ambiguity separately.
func TestRgGnuArgsDirectoryOptionErrors(t *testing.T) {
	for _, flag := range []string{"-d", "--directories", "--dir"} {
		args, err := rgParseGnuArgs([]string{"hit", "directory", flag}, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.Flag != flag ||
			diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Error(), "needs a value") {
			t.Errorf("missing value for %s = %+v, %v", flag, args, err)
		}
	}
	for _, c := range []struct {
		argv      []string
		value     string
		ambiguous bool
	}{
		{argv: []string{"--directories="}, ambiguous: true},
		{argv: []string{"-dr"}, value: "r", ambiguous: true},
		{argv: []string{"-dre"}, value: "re", ambiguous: true},
		{argv: []string{"-dopen"}, value: "open"},
		{argv: []string{"-dskipr"}, value: "skipr"},
		{argv: []string{"--directories=SKIP"}, value: "SKIP"},
		{argv: []string{"--directories", "--recursive"}, value: "--recursive"},
	} {
		argv := append(slices.Clone(c.argv), "hit", "directory")
		args, err := rgParseGnuArgs(argv, defaultRgArgsSettings())
		var diagnostic *rgGnuDirectoryValueError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.value != c.value || diagnostic.ambiguous != c.ambiguous {
			t.Errorf("grep %q = %+v, %v, want directory value %q and ambiguity %v", argv, args, err, c.value, c.ambiguous)
		}
	}
	args, err := rgParseGnuArgs([]string{"--d=skip", "hit", "directory"}, defaultRgArgsSettings())
	var diagnostic *rgArgsError
	const want = "grep: option \"--d\" is ambiguous (--devices, --directories, --dereference-recursive)"
	if args != nil || !errors.As(err, &diagnostic) || diagnostic.Flag != "--d" || diagnostic.Error() != want {
		t.Fatalf("ambiguous GNU long option = %+v, %v", args, err)
	}
}

// The last listing mode wins among listing options, which take precedence over count.
// Quiet overrides output regardless of where it appears.
func TestRgGnuArgsOutputModes(t *testing.T) {
	cases := []struct {
		options []string
		mode    rgArgsMode
		quiet   bool
	}{
		{options: []string{"-c"}, mode: rgArgsModeCount},
		{options: []string{"-lc"}, mode: rgArgsModeFilesWithMatches},
		{options: []string{"--count", "--files-with-matches", "--files-without-match"}, mode: rgArgsModeFilesWithoutMatch},
		{options: []string{"-Ll"}, mode: rgArgsModeFilesWithMatches},
		{options: []string{"--silent", "-L", "-c"}, mode: rgArgsModeLines, quiet: true},
		{options: []string{"-Lcq"}, mode: rgArgsModeLines, quiet: true},
		{options: []string{"--quiet"}, mode: rgArgsModeLines, quiet: true},
	}
	for _, c := range cases {
		argv := append(slices.Clone(c.options), "pattern", "file")
		got := rgTestGnuArgs(t, argv...)
		if got.Mode != c.mode || got.Quiet != c.quiet {
			t.Errorf("grep %q = mode %d, quiet %v, want mode %d, quiet %v", argv, got.Mode, got.Quiet, c.mode, c.quiet)
		}
	}
}

// Directional context overrides the most recent general context, including explicit
// zeros. The match limit distinguishes zero from GNU's unrestricted -1.
func TestRgGnuArgsContextAndCount(t *testing.T) {
	cases := []struct {
		options  []string
		before   uint64
		after    uint64
		maxCount uint64
		limited  bool
	}{
		{options: []string{"-A3", "-C1", "-C7", "-B0", "-m0"}, before: 0, after: 3, maxCount: 0, limited: true},
		{options: []string{"-B2", "-C3", "-A4", "-A0"}, before: 2, after: 0},
		{options: []string{"--context=5", "--max-count=9", "-m-1"}, before: 5, after: 5},
		{options: []string{"--before-context", " \t+3", "--after-context=2", "-m", "007"}, before: 3, after: 2, maxCount: 7, limited: true},
		{options: []string{"-C999999999999999999999999999999", "-m999999999999999999999999999999"},
			before: math.MaxInt64, after: math.MaxInt64, maxCount: math.MaxInt64, limited: true},
	}
	for _, c := range cases {
		argv := append(slices.Clone(c.options), "pattern", "file")
		got := rgTestGnuArgs(t, argv...)
		if got.BeforeContextLineCount != c.before || got.AfterContextLineCount != c.after ||
			(got.MaxCount != nil) != c.limited || got.MaxCount != nil && *got.MaxCount != c.maxCount {
			t.Errorf("grep %q = before %d, after %d, count %v", argv, got.BeforeContextLineCount, got.AfterContextLineCount, got.MaxCount)
		}
	}
}

// The file filters preserve include/exclude precedence and the read options remain requests for the adapter.
func TestRgGnuArgsFiltersAndBinary(t *testing.T) {
	args := rgTestGnuArgs(t, "pattern", "--include=*.txt", "dir", "--exclude", "private*", "--include", "private-public.txt",
		"--exclude-dir=build/", "-Ia", "--color=never", "--colour=never", "--ur-max-read=2M", "--ur-untrusted", "include")
	want := []rgGnuPathFilter{
		{Kind: rgGnuIncludeFile, Glob: "*.txt"},
		{Kind: rgGnuExcludeFile, Glob: "private*"},
		{Kind: rgGnuIncludeFile, Glob: "private-public.txt"},
		{Kind: rgGnuExcludeDirectory, Glob: "build/"},
	}
	if !slices.Equal(args.PathFilters, want) || args.Binary != rgGnuBinaryText || args.MaxReadByteCount != 2*1024*1024 ||
		!args.IncludeUntrusted || !args.Hidden || args.NoIgnore {
		t.Fatalf("file filter and boundary options = %+v", args)
	}
	if args := rgTestGnuArgs(t, "--text", "-I", "pattern", "dir"); args.Binary != rgGnuBinarySkip {
		t.Fatalf("binary option order = %+v", args)
	}
}

// Required file operands produce a path request. A bare dash cannot read either kind of input from stdin.
func TestRgGnuArgsRequiresPaths(t *testing.T) {
	cases := []struct {
		argv   []string
		flag   string
		reason string
	}{
		{argv: nil, reason: "provide a pattern and a path"},
		{argv: []string{"-r", "pattern"}, reason: "provide a path"},
		{argv: []string{"-e", ""}, reason: "provide a path"},
		{argv: []string{"pattern", ""}, reason: "provide a path"},
		{argv: []string{"pattern", "one", ""}, reason: "provide a path"},
		{argv: []string{"-m0", "pattern"}, reason: "provide a path"},
		{argv: []string{"pattern", "one", "-"}, reason: "standard input"},
		{argv: []string{"pattern", "--", "-"}, reason: "standard input"},
		{argv: []string{"-f-", "file"}, flag: "-f", reason: "standard input"},
		{argv: []string{"--file=", "file"}, flag: "--file", reason: "provide a pattern file path"},
	}
	for _, c := range cases {
		args, err := rgParseGnuArgs(c.argv, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.Kind != rgArgsErrorUsage ||
			diagnostic.Flag != c.flag || diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Error(), c.reason) {
			t.Errorf("grep %q = %+v, %v, want %q on %q", c.argv, args, err, c.reason, c.flag)
		}
	}
}

// The parser distinguishes usage errors and named refusals without falling back to another regex dialect.
func TestRgGnuArgsRefusals(t *testing.T) {
	cases := []struct {
		argv   []string
		flag   string
		kind   rgArgsErrorKind
		reason string
	}{
		{argv: []string{"-iP", "pattern", "file"}, flag: "-P", kind: rgArgsErrorUnsupported, reason: "Perl-compatible"},
		{argv: []string{"--perl-regexp", "pattern", "file"}, flag: "--perl-regexp", kind: rgArgsErrorUnsupported, reason: "Perl-compatible"},
		{argv: []string{"--perl", "pattern", "file"}, flag: "--perl", kind: rgArgsErrorUnsupported, reason: "Perl-compatible"},
		{argv: []string{"-EF", "pattern", "file"}, flag: "-F", reason: "conflicting pattern modes"},
		{argv: []string{"-G", "-E", "pattern", "file"}, flag: "-E", reason: "conflicting pattern modes"},
		{argv: []string{"--no-ignore-vcs", "pattern", "file"}, flag: "--no-ignore-vcs", kind: rgArgsErrorUnsupported, reason: "supported set"},
		{argv: []string{"--binary", "pattern", "file"}, flag: "--binary", kind: rgArgsErrorUnsupported, reason: "supported set"},
		{argv: []string{"--line-b", "pattern", "file"}, flag: "--line-b", kind: rgArgsErrorUnsupported, reason: "supported set"},
		{argv: []string{"--fixed=unused", "pattern", "file"}, flag: "--fixed", reason: "does not take a value"},
		{argv: []string{"--pcre2", "pattern", "file"}, flag: "--pcre2", kind: rgArgsErrorUnsupported, reason: "supported set"},
		{argv: []string{"--color=auto", "pattern", "file"}, flag: "--color", kind: rgArgsErrorUnsupported, reason: "--color=never"},
		{argv: []string{"--col=AuTo", "pattern", "file"}, flag: "--col", kind: rgArgsErrorUnsupported, reason: "--color=never"},
		{argv: []string{"--colour=ALWAYS", "pattern", "file"}, flag: "--colour", kind: rgArgsErrorUnsupported, reason: "--color=never"},
		{argv: []string{"--color", "never", "pattern", "file"}, flag: "--color", kind: rgArgsErrorUnsupported, reason: "--color=never"},
		{argv: []string{"--col", "never", "pattern", "file"}, flag: "--col", kind: rgArgsErrorUnsupported, reason: "--color=never"},
		{argv: []string{"--line-number=1", "pattern", "file"}, flag: "--line-number", reason: "does not take a value"},
		{argv: []string{"-e"}, flag: "-e", reason: "needs a value"},
		{argv: []string{"pattern", "file", "--exclude"}, flag: "--exclude", reason: "needs a value"},
		{argv: []string{"-A1n", "pattern", "file"}, flag: "-A", reason: "invalid count"},
		{argv: []string{"-C=2", "pattern", "file"}, flag: "-C", reason: "invalid count"},
		{argv: []string{"-B", "-1", "pattern", "file"}, flag: "-B", reason: "invalid count"},
		{argv: []string{"-m999999999999999999999999999999x", "pattern", "file"}, flag: "-m", reason: "invalid count"},
		{argv: []string{"--ur-max-read=0", "pattern", "file"}, flag: "--ur-max-read", reason: "positive byte count"},
		{argv: []string{"--ur-untrusted=exclude", "pattern", "file"}, flag: "--ur-untrusted", reason: "expects include"},
	}
	for _, c := range cases {
		args, err := rgParseGnuArgs(c.argv, defaultRgArgsSettings())
		var diagnostic *rgArgsError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.Flag != c.flag ||
			diagnostic.Kind != c.kind || diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Error(), c.reason) {
			t.Errorf("grep %q = %+v, %v, want %q on %q", c.argv, args, err, c.reason, c.flag)
		}
	}
}

// The parser enforces argument count and byte limits before applying options.
func TestRgGnuArgsBounds(t *testing.T) {
	settings := rgArgsSettings{MaxArgCount: 2, MaxArgByteCount: 6}
	if args, err := rgParseGnuArgs([]string{"x", "local"}, settings); err != nil || args == nil {
		t.Fatalf("exactly at the limits = %+v, %v", args, err)
	}
	for _, c := range []struct {
		argv   []string
		reason string
	}{
		{argv: []string{"-P", "x", "local"}, reason: "too many arguments"},
		{argv: []string{"-P", "local"}, reason: "arguments exceed"},
		{argv: []string{"x\x00", "file"}, reason: "null byte"},
	} {
		args, err := rgParseGnuArgs(c.argv, settings)
		var diagnostic *rgArgsError
		if args != nil || !errors.As(err, &diagnostic) || diagnostic.ExitCode() != 2 || !strings.Contains(diagnostic.Error(), c.reason) {
			t.Errorf("grep %q = %+v, %v, want %q", c.argv, args, err, c.reason)
		}
	}
}

// Pattern mode and common matching controls feed the existing compiler through the argv representation.
func TestRgGnuArgsFeedsPatternEngine(t *testing.T) {
	cases := []struct {
		argv   []string
		mode   rgGnuPatternMode
		record string
		want   rgPatternSpan
		found  bool
	}{
		{argv: []string{"-G", "-e", "a|aa", "file"}, mode: rgGnuBasic, record: "aa"},
		{argv: []string{"-Eix", "--extended-regexp", "-e", "a|aa", "file"}, mode: rgGnuExtended, record: "AA",
			want: rgPatternSpan{Start: 0, End: 2}, found: true},
		{argv: []string{"-F", "-e", "a|aa", "file"}, mode: rgGnuFixed, record: "a|aa",
			want: rgPatternSpan{Start: 0, End: 4}, found: true},
	}
	for _, c := range cases {
		args := rgTestGnuArgs(t, c.argv...)
		if args.PatternMode != c.mode || args.FixedStrings != (c.mode == rgGnuFixed) || len(args.PatternSources) != 1 {
			t.Fatalf("mode projection for %q = %+v", c.argv, args)
		}
		options := rgGnuPatternOptions{
			Mode:       args.PatternMode,
			IgnoreCase: args.Case == rgArgsCaseInsensitive,
			WholeWord:  args.WordRegexp,
			WholeLine:  args.WholeLine,
		}
		got, found := rgGnuTestSpan(t, options, []string{args.PatternSources[0].Value}, c.record, 0)
		if got != c.want || found != c.found {
			t.Errorf("grep %q on %q = %+v, found %v, want %+v, found %v", c.argv, c.record, got, found, c.want, c.found)
		}
	}
}
