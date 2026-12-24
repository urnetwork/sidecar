//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Runs the private GNU workspace adapter through real Harness calls and rooted fixture files.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

// The private adapter uses the same result details as the other workspace search frontend.
type harnessGnuGrepTestDetails struct {
	ExitCode int    `json:"exit_code"`
	Stop     string `json:"stop"`
}

// Sends a model argv envelope to the private execution adapter and reads its result details.
func harnessGnuGrepTestCall(t *testing.T, ctx context.Context, settings *HarnessSettings, search harnessRgSettings, argv ...string) (*HarnessToolResult, harnessGnuGrepTestDetails) {
	t.Helper()
	input, err := json.Marshal(struct {
		Args []string `json:"args"`
	}{Args: argv})
	if err != nil {
		t.Fatal(err)
	}
	result, err := harnessExecuteGnuGrep(ctx, input, settings, search, defaultRgGnuSettings())
	if err != nil || result == nil || result.Trust != HarnessToolTrusted {
		t.Fatalf("%q result %+v, %v", argv, result, err)
	}
	details := harnessGnuGrepTestDetails{ExitCode: -1}
	if err := json.Unmarshal(result.Details, &details); err != nil {
		t.Fatal(err)
	}
	return result, details
}

// Checks the combined stdout, stderr, and exit trailer with the default Harness workspace limits.
func harnessGnuGrepCheck(t *testing.T, workspace *harnessWorkspace, want string, exitCode int, argv ...string) {
	t.Helper()
	result, details := harnessGnuGrepTestCall(t, harnessGrepTestContext(t, workspace), DefaultHarnessSettings(), defaultHarnessRgSettings(), argv...)
	if result.Text != want || details.ExitCode != exitCode || details.Stop != "" {
		t.Fatalf("%q: output %q, want %q; details %+v, want exit %d",
			argv, result.Text, want, details, exitCode)
	}
}

// Ordered operands, including repeated operands, use resolved -f and inline patterns in the real matcher.
func TestHarnessGnuGrepOrderedSearch(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"patterns": "needle\n", "two": "a aa\n", "one": "needle\nzzz\n",
	})
	harnessGnuGrepCheck(t, workspace,
		"two:1:0:a\ntwo:1:2:aa\none:1:0:needle\ntwo:1:0:a\ntwo:1:2:aa\n", 0,
		"-Enbo", "-e", "a|aa", "-f", "patterns", "two", "one", "two")
}

// The raw-byte workspace leg keeps GNU record and filename separators on output.
func TestHarnessGnuGrepNullOutput(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"f": "other\x00hit\x00"})
	harnessGnuGrepCheck(t, workspace, "f\x002:6:hit\x00", 0, "-FzZHnb", "hit", "f")
}

// Hidden files are searched, and CLI directory filters prune before ignore files can be opened.
func TestHarnessGnuGrepRecursiveFilters(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"tree/.ignore":        "ignore.txt\n",
		"tree/.hidden.txt":    "hit\n",
		"tree/ignore.txt":     "hit\n",
		"tree/keep.txt":       "hit\n",
		"tree/other.txt":      "hit\n",
		"tree/prune/.ignore":  strings.Repeat("x", 1024),
		"tree/prune/keep.txt": "hit\n",
	})
	walk := defaultHarnessRgSettings()
	walk.walk.MaxIgnoreFileByteCount = 64
	ctx := harnessGrepTestContext(t, workspace)
	result, details := harnessGnuGrepTestCall(t, ctx, DefaultHarnessSettings(), walk,
		"-r", "--include=*.txt", "--exclude=*.txt", "--include=keep.txt", "--include=.hidden.txt", "--include=ignore.txt",
		"--exclude-dir=prune", "hit", "./tree/")
	if result.Text != "./tree/.hidden.txt:hit\n./tree/keep.txt:hit\n" || details.ExitCode != 0 || details.Stop != "" {
		t.Fatalf("filtered output %q, details %+v", result.Text, details)
	}
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "-r", "--exclude-dir=prune", "--include=ignore.txt", "hit", "tree/ignore.txt")
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "-r", "--exclude-dir=prune", "hit", "tree/prune/keep.txt")
}

// GNU's glob decisions use explicit suffixes and discovered basenames before leasing file bytes.
func TestHarnessGnuGrepGlobScopes(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"dir/keep.txt": "hit\n", "dir/deep/keep.txt": "hit\n", "a": "hit\n", "b": "hit\n", "7": "hit\n",
		"[z": "hit\n", "ab": "hit\n",
	})
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "--incl=dir/*", "hit", "./dir/deep/keep.txt")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-r", "--incl=dir/*", "hit", "./dir")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--incl=?keep.txt", "hit", "dir//keep.txt")
	harnessGnuGrepCheck(t, workspace, "b:hit\n7:hit\n", 0, "--include=[!a]", "hit", "a", "b", "7")
	harnessGnuGrepCheck(t, workspace, "7:hit\n", 0, "--include=[[:digit:]]", "hit", "a", "7")
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "--include=[z", "hit", "[z")
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "--include=a\\b", "hit", "ab")
	harnessGnuGrepCheck(t, workspace, "b:hit\n7:hit\n", 0, "--exclude=a*", "--include=b", "hit", "a", "b", "7")
	harnessGnuGrepCheck(t, workspace, "b:hit\n", 0, "--include=b", "--exclude=a*", "hit", "a", "b", "7")
}

// Quoted wildcards, raw byte classes, and newline spellings are matched as path bytes.
func TestHarnessGnuGrepGlobByteSpelling(t *testing.T) {
	for _, c := range []struct {
		pattern string
		name    string
		want    bool
	}{
		{pattern: "a\\*b", name: "a*b", want: true},
		{pattern: "a\\*b", name: "axxb"},
		{pattern: "north\nsouth", name: "north\nsouth", want: true},
		{pattern: "[a-b-c]", name: "-", want: true},
		{pattern: "[a-b-c]", name: "c", want: true},
		{pattern: "[[:bogus:]]", name: "a"},
		{pattern: "?", name: "\xff", want: true},
		{pattern: "?", name: "é"},
	} {
		filter, err := harnessGnuGrepFilter(t.Context(), []rgGnuPathFilter{{Kind: rgGnuIncludeFile, Glob: c.pattern}}, defaultRgGnuSettings())
		if err != nil {
			t.Fatal(err)
		}
		if got := filter(rgWalkCandidate{Name: c.name}); got != c.want {
			t.Errorf("glob %q on %q matched %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

// GNU accepts bytes matched before an unknown class and can choose different suffixes in one bracket.
func TestHarnessGnuGrepOrderedMalformedGlobMembers(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a": "hit\n", "b": "hit\n", "7": "hit\n", "db]": "hit\n", "x": "hit\n",
	})
	harnessGnuGrepCheck(t, workspace, "a:hit\n", 0, "--include=[a[:bogus:]]", "hit", "a", "b")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--include=[[:bogus:]a]", "hit", "a", "b")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--include=[!a[:bogus:]]", "hit", "a", "b")
	harnessGnuGrepCheck(t, workspace, "db]:hit\n", 0, "--include=[a-[:digit:]b]", "hit", "7", "b", "db]")
	harnessGnuGrepCheck(t, workspace, "x:hit\ndb]:hit\n", 0, "--include=[xa-[:digit:]b]", "hit", "x", "7", "db]")
}

// The pinned GNU gnulib build distinguishes a literal fallback from an already matched
// bracket member, validates skipped equivalence markup, and bounds its class names.
func TestHarnessGnuGrepPinnedBracketLexing(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"[[": "hit\n", "[z": "hit\n", "[a]": "hit\n", "1a]": "hit\n",
		"xa]": "hit\n", "a]": "hit\n", "b]": "hit\n", "a": "hit\n", "x": "hit\n", "[a-": "hit\n", "[-": "hit\n",
	})
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--include=[[", "hit", "[[")
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "--include=[z", "hit", "[z")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--include=[a-", "hit", "[a-")
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "--include=[-", "hit", "[-")
	harnessGnuGrepCheck(t, workspace, "[a]:hit\n1a]:hit\n", 0, "--include=[[:1:]a]", "hit", "[a]", "1a]", "a")
	harnessGnuGrepCheck(t, workspace, "[a]:hit\nxa]:hit\n", 0, "--include=[x[:1:]a]", "hit", "[a]", "xa]", "x")
	harnessGnuGrepCheck(t, workspace, "a]:hit\nb]:hit\n", 0, "--include=[x[=ab=]]", "hit", "x", "a]", "b]")
	harnessGnuGrepCheck(t, workspace, "x:hit\na]:hit\n", 0, "--include=[x[=a=]]", "hit", "x", "a]", "a")
	harnessGnuGrepCheck(t, workspace, "a]:hit\n", 0, "--include=[[.a.]]", "hit", "a", "a]")
	harnessGnuGrepCheck(t, workspace, "a]:hit\n", 0, "--include=[[=a=]]", "hit", "a", "a]")
	for _, c := range []struct {
		size int
		text string
		exit int
	}{
		{size: 12, text: "hit\n"},
		{size: 13, text: "exit 1 (no match)\n", exit: 1},
		{size: 140, text: "exit 1 (no match)\n", exit: 1},
	} {
		pattern := "[x[:" + strings.Repeat("a", c.size) + ":]]"
		harnessGnuGrepCheck(t, workspace, c.text, c.exit, "--include="+pattern, "hit", "x")
	}
}

// Repeated multi-exit classes share suffix nodes but have exponentially many paths.
// An over-budget glob must stop before a depth walk visits those paths.
func TestHarnessGnuGrepBoundsRepeatedBracketSuffixes(t *testing.T) {
	const instructionLimit = 64
	ctx := &rgPrintGnuCountingContext{Context: t.Context()}
	build := &rgPatternBuild{ctx: ctx, settings: defaultRgPatternSettings()}
	glob := strings.Repeat("[xa-[:digit:]b]", 16)
	program, _, err := harnessCompileGnuPathGlob(build, glob, instructionLimit, defaultRgGnuSettings())
	if program != nil || err == nil || !strings.Contains(err.Error(), "path filters exceed the instruction limit") {
		t.Fatalf("repeated bracket suffixes returned program %v, %v", program, err)
	}
	if limit := build.nodeCount + instructionLimit + 2; ctx.checks > limit {
		t.Fatalf("repeated suffixes checked context %d times with a bound of %d", ctx.checks, limit)
	}
}

// Directory and missing-path errors are ordered, recoverable, and suppressible without changing status.
func TestHarnessGnuGrepTraversalDiagnostics(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"tree/nested": "hit\n", "file": "hit\n"})
	harnessGnuGrepCheck(t, workspace,
		"file:hit\ngrep: absent-b: No such file or directory\ngrep: tree: Is a directory\ngrep: absent-a: No such file or directory\nexit 2\n",
		2, "hit", "absent-b", "tree", "file", "absent-a")
	harnessGnuGrepCheck(t, workspace, "file:hit\nexit 2\n", 2, "-s", "hit", "tree", "file", "absent-a")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--exclude-dir=tree", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, "grep: tree/: Is a directory\nexit 2\n", 2, "--exclude-dir=tree/", "hit", "tree/")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "--exclude-dir=tree/*", "hit", "tree/")
	harnessGnuGrepCheck(t, workspace, "grep: absent-b: No such file or directory\nexit 0 (a match)\n",
		0, "-q", "hit", "absent-b", "file", "absent-a")
	harnessGnuGrepCheck(t, workspace, "grep: absent-a: No such file or directory\nexit 2\n",
		2, "-q", "-m2", "hit", "file", "absent-a")
}

// An explicit regular component required to be a directory is diagnosed before exclusion runs.
func TestHarnessGnuGrepNotDirectoryBeforeFilter(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"data": "hit\n"})
	harnessGnuGrepCheck(t, workspace,
		"grep: data/: Not a directory\ngrep: data/.: Not a directory\ngrep: data/child: Not a directory\nexit 2\n",
		2, "--exclude=*", "hit", "data/", "data/.", "data/child")
	harnessGnuGrepCheck(t, workspace, "exit 2\n", 2, "-s", "--exclude=*", "hit", "data/")
}

// An explicit zero context survives GNU option spelling and grouping, but pattern and path words stay literal.
func TestHarnessGnuGrepExplicitZeroContext(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"f": "hit\n-C0\nhit\n-C0\n"})
	harnessGnuGrepCheck(t, workspace, "hit\n--\nhit\n", 0, "-F", "--cont=0", "hit", "f")
	harnessGnuGrepCheck(t, workspace, "hit\n--\nhit\n", 0, "--colour=never", "-FC0", "hit", "f")
	harnessGnuGrepCheck(t, workspace, "-C0\n-C0\n", 0, "-F", "-e", "-C0", "f")
	harnessGnuGrepCheck(t, workspace, "-C0\n-C0\n", 0, "-F", "--", "-C0", "f")
}

// No-op selection skips search operands, while effective -L still lists or diagnoses each named file.
func TestHarnessGnuGrepOperandPreflight(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"empty": "", "file": "hit\n"})
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-c", "-m0", "[", "missing")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-vc", "", "missing")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-c", "-f", "empty", "missing")
	harnessGnuGrepCheck(t, workspace, "file\ngrep: missing: No such file or directory\nexit 2\n",
		2, "-L", "-m0", "hit", "file", "missing")
	harnessGnuGrepCheck(t, workspace, "1\n", 0, "-vc", "-f", "empty", "file")
}

// Effective -L -m0 probes admitted files even with no raw allowance. An admitted directory
// contributes its filename and its diagnostic in the command's respective streams.
func TestHarnessGnuGrepNamesOnlyOpen(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"pattern": "t", "data": "large\n", "directory/other": "hit\n"})
	settings := DefaultHarnessSettings()
	settings.GrepFileByteCount = 1
	search := defaultHarnessRgSettings()
	search.readByteCount = 1
	ctx := harnessGrepTestContext(t, workspace)
	result, details := harnessGnuGrepTestCall(t, ctx, settings, search, "-L", "-m0", "-f", "pattern", "directory", "data", "missing")
	want := "data\ngrep: directory: Is a directory\ngrep: missing: No such file or directory\nexit 2\n"
	silent := "data\nexit 2\n"
	if rgWalkWorkspaceDirectoryProbeSupported {
		want = "directory\n" + want
		silent = "directory\n" + silent
	}
	if result.Text != want || details.ExitCode != 2 || details.Stop != "" {
		t.Fatalf("names-only result %q, want %q, details %+v", result.Text, want, details)
	}
	harnessGnuGrepCheck(t, workspace, silent, 2, "-Ls", "-m0", "hit", "directory", "data")
	result, details = harnessGnuGrepTestCall(t, ctx, settings, search,
		"-L", "-m0", "-dskip", "-f", "pattern", "directory", "data", "missing")
	const skipped = "data\ngrep: missing: No such file or directory\nexit 2\n"
	if result.Text != skipped || details.ExitCode != 2 || details.Stop != "" {
		t.Fatalf("names-only directory skip result %q, want %q, details %+v", result.Text, skipped, details)
	}
}

// An opened nonrecursive directory contributes a zero count or its name before the Harness's diagnostics.
func TestHarnessGnuGrepTerminalDirectorySummaries(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"directory/other": "hit\n", "regular": "hit\n"})
	const issue = "grep: directory: Is a directory\n"
	const failure = "exit 2\n"
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-L", "-m0", "--exclude-dir=directory", "hit", "directory")
	if !rgWalkWorkspaceDirectoryProbeSupported {
		harnessGnuGrepCheck(t, workspace, issue+failure, 2, "-L", "hit", "directory")
		harnessGnuGrepCheck(t, workspace, issue+failure, 2, "-c", "hit", "directory")
		return
	}
	harnessGnuGrepCheck(t, workspace, "directory\n"+issue+failure, 2, "-L", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, "directory\n"+issue+failure, 2, "-L", "-m1", "hit", "directory", "regular")
	harnessGnuGrepCheck(t, workspace, "directory\n"+failure, 2, "-Ls", "hit", "directory", "missing", "regular")
	harnessGnuGrepCheck(t, workspace, "0\n"+issue+failure, 2, "-c", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, "directory:0\nregular:1\n"+issue+"grep: missing: No such file or directory\n"+failure,
		2, "-c", "hit", "directory", "regular", "missing")
	harnessGnuGrepCheck(t, workspace, "directory:0\n"+issue+failure, 2, "-cH", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, "0\n1\n"+issue+failure, 2, "-ch", "hit", "directory", "regular")
	harnessGnuGrepCheck(t, workspace, "directory\x000\nregular\x001\n"+issue+failure, 2, "-cZ", "hit", "directory", "regular")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-c", "-m0", "hit", "directory", "missing")
}

// Only an admitted directory that can be opened contributes output. A literal "/."
// needs search permission, while a bare or slash-terminated read-only directory does not.
func TestHarnessGnuGrepTerminalDirectoryPermission(t *testing.T) {
	if !rgWalkWorkspaceDirectoryProbeSupported || os.Geteuid() == 0 {
		t.Skip("requires enforced Unix owner permissions and rooted directory probes")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"denied/leaf": "hit\n", "read-only/leaf": "hit\n", "search-only/leaf": "hit\n", "regular": "hit\n",
	})
	if err := workspace.root.Symlink("read-only", "read-link"); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "denied", mode: 0},
		{name: "read-only", mode: 0o400},
		{name: "search-only", mode: 0o100},
	} {
		if err := workspace.root.Chmod(directory.name, directory.mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := workspace.root.Chmod(directory.name, 0o700); err != nil {
				t.Error(err)
			}
		})
	}
	const denied = "grep: denied: Permission denied\n"
	const readOnly = "grep: read-only: Is a directory\n"
	const failure = "exit 2\n"
	harnessGnuGrepCheck(t, workspace, "read-only\nregular\n"+denied+readOnly+failure, 2,
		"-L", "-m0", "hit", "denied", "read-only", "regular")
	harnessGnuGrepCheck(t, workspace, "read-only\nregular\n"+failure, 2, "-Ls", "-m0", "hit", "denied", "read-only", "regular")
	harnessGnuGrepCheck(t, workspace, "read-only:0\nregular:1\n"+denied+readOnly+failure, 2, "-c", "hit", "denied", "read-only", "regular")
	harnessGnuGrepCheck(t, workspace, "read-only/\ngrep: read-only/: Is a directory\n"+failure, 2, "-L", "hit", "read-only/")
	harnessGnuGrepCheck(t, workspace, "grep: read-only/.: Permission denied\n"+failure, 2, "-L", "hit", "read-only/.")
	harnessGnuGrepCheck(t, workspace, "read-link\ngrep: read-link: Is a directory\n"+failure, 2, "-L", "hit", "read-link")
	harnessGnuGrepCheck(t, workspace, "grep: search-only: Permission denied\n"+failure, 2, "-c", "hit", "search-only")
	harnessGnuGrepCheck(t, workspace, denied+failure, 2, "-L", "-m0", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, failure, 2, "-Ls", "-m0", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-L", "-m0", "--exclude-dir=read-only", "hit", "read-only")
	harnessGnuGrepCheck(t, workspace, denied+failure, 2, "-dread", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, denied+failure, 2, "-dskip", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, failure, 2, "-dskip", "-s", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, "regular:hit\ngrep: missing: No such file or directory\n"+denied+failure, 2,
		"-dskip", "hit", "missing", "read-only", "regular", "denied")
	harnessGnuGrepCheck(t, workspace, "regular\n"+denied+failure, 2,
		"-L", "-m0", "-dskip", "hit", "read-only", "regular", "denied")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-dskip", "hit", "read-only/")
	harnessGnuGrepCheck(t, workspace, "grep: read-only/.: Permission denied\n"+failure, 2, "-dskip", "hit", "read-only/.")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-c", "-m0", "-dskip", "hit", "denied", "missing")
}

// Directory actions change traversal without changing regular operands, summaries, or path diagnostics.
func TestHarnessGnuGrepDirectoryModes(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"directory/leaf": "hit leaf\n", "regular": "hit regular\n"})
	const noMatch = "exit 1 (no match)\n"
	const directoryError = "grep: directory: Is a directory\nexit 2\n"
	const leafMatch = "directory/leaf:hit leaf\n"
	harnessGnuGrepCheck(t, workspace, directoryError, 2, "-r", "-dread", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-rdskip", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-dskip", "--exclude-dir=directory", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, leafMatch, 0, "-dskip", "--directories=recurse", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, leafMatch, 0, "-r", "-dread", "-drec", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-drec", "--exclude-dir=directory", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, "regular:1\n", 0, "-c", "--dir", "s", "hit", "directory", "regular")
	harnessGnuGrepCheck(t, workspace, "grep: regular/: Not a directory\nexit 2\n", 2, "-dskip", "hit", "regular/")
	harnessGnuGrepCheck(t, workspace, "hit regular\n", 0, "-drec", "hit", "regular")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-drec", "--exclude-dir=.", "hit", ".")
	const missingPath = "grep: provide a path to search\nexit 2\n"
	harnessGnuGrepCheck(t, workspace, missingPath, 2, "-drec", "--exclude-dir=.", "hit")
	harnessGnuGrepCheck(t, workspace, missingPath, 2, "-dread", "hit")
	harnessGnuGrepCheck(t, workspace, missingPath, 2, "-dskip", "hit")
}

// Recursive directory glob exclusions keep explicit open errors and prune discovered entries before opening them.
func TestHarnessGnuGrepRecursiveDirectoryExclusionPermissions(t *testing.T) {
	if !rgWalkWorkspaceDirectoryProbeSupported || os.Geteuid() == 0 {
		t.Skip("requires enforced Unix owner permissions and rooted directory probes")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"denied/leaf": "hit denied\n", "read-only/leaf": "hit read-only\n", "tree/child/leaf": "hit child\n",
		"tree/regular": "hit regular child\n", "regular": "hit regular\n",
	})
	for _, link := range []struct{ target, name string }{
		{target: "denied", name: "alias"},
		{target: "../denied", name: "tree/alias-child"},
	} {
		if err := workspace.root.Symlink(link.target, link.name); err != nil {
			t.Fatal(err)
		}
	}
	for _, directory := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "denied", mode: 0},
		{name: "tree/child", mode: 0},
		{name: "read-only", mode: 0o400},
	} {
		if err := workspace.root.Chmod(directory.name, directory.mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := workspace.root.Chmod(directory.name, 0o700); err != nil {
				t.Error(err)
			}
		})
	}
	const denied = "grep: denied: Permission denied\n"
	const alias = "grep: alias: Permission denied\n"
	const failure = "exit 2\n"
	const noMatch = "exit 1 (no match)\n"
	const match = "exit 0 (a match)\n"
	harnessGnuGrepCheck(t, workspace, denied+failure, 2, "-r", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, denied+failure, 2, "-drec", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, alias+failure, 2, "-R", "--exclude-dir=alias", "hit", "alias")
	harnessGnuGrepCheck(t, workspace, alias+failure, 2, "-drec", "--exclude-dir=alias", "hit", "alias")
	harnessGnuGrepCheck(t, workspace, failure, 2, "-s", "-drec", "--exclude-dir=denied", "hit", "denied")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-drec", "--exclude-dir=read-only", "hit", "read-only")
	harnessGnuGrepCheck(t, workspace, "tree/regular:hit regular child\n", 0, "-drec", "--exclude-dir=child", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, "tree/regular:hit regular child\n", 0,
		"-R", "--exclude-dir=child", "--exclude-dir=alias-child", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, "regular:hit regular\ngrep: missing: No such file or directory\n"+denied+failure, 2,
		"-drec", "--exclude-dir=denied", "hit", "missing", "denied", "regular")
	harnessGnuGrepCheck(t, workspace, match, 0, "-q", "-drec", "--exclude-dir=denied", "hit", "regular", "denied")
	harnessGnuGrepCheck(t, workspace, denied+match, 0, "-q", "-drec", "--exclude-dir=denied", "hit", "denied", "regular")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-c", "-m0", "-drec", "--exclude-dir=denied", "hit", "denied")
}

// Missing action values and supplied unusable values retain their separate GNU exit statuses.
func TestHarnessGnuGrepDirectoryOptionErrors(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"regular": "hit\n"})
	harnessGnuGrepCheck(t, workspace, "grep: option \"-d\" needs a value\nexit 2\n", 2, "hit", "regular", "-d")
	harnessGnuGrepCheck(t, workspace, "grep: invalid argument \"open\" for --directories, expected read, recurse or skip\nexit 1\n",
		1, "hit", "regular", "-dopen")
	harnessGnuGrepCheck(t, workspace, "grep: ambiguous argument \"re\" for --directories, expected read, recurse or skip\nexit 1\n",
		1, "hit", "regular", "--directories=re")
}

// A failed rooted open omits the file, preserves its errno, and does not prevent visiting a sibling.
func TestHarnessGnuGrepNamesOnlyOpenPermission(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires enforced Unix owner read permissions")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"deny": "unreadable\n", "data": "hit\n"})
	if err := workspace.root.Chmod("deny", 0); err != nil {
		t.Fatal(err)
	}
	harnessGnuGrepCheck(t, workspace, "data\ngrep: deny: Permission denied\nexit 2\n", 2, "-L", "-m0", "hit", "deny", "data")
	harnessGnuGrepCheck(t, workspace, "data\nexit 2\n", 2, "-Ls", "-m0", "hit", "deny", "data")
}

// Pattern files and searched files share one raw allowance; an explicit cap can raise or lower it.
func TestHarnessGnuGrepSharedReadAllowance(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"p": "hit\n", "a": "hit\n", "b": "hit\n"})
	ctx := harnessGrepTestContext(t, workspace)
	settings := DefaultHarnessSettings()
	walk := defaultHarnessRgSettings()
	walk.readByteCount = 8
	const stop = "[sidecar] grep stopped at the workspace read limit. Narrow the workspace paths.\n"
	for _, c := range []struct {
		limit  string
		output string
		exit   int
	}{
		{output: "a:hit\n" + stop},
		{limit: "--ur-max-read=12", output: "a:hit\nb:hit\n" + stop},
		{limit: "--ur-max-read=7", output: stop + "exit 1 (no match)\n", exit: 1},
	} {
		var argv []string
		if c.limit != "" {
			argv = append(argv, c.limit)
		}
		argv = append(argv, "-f", "p", "a", "b", "missing")
		result, details := harnessGnuGrepTestCall(t, ctx, settings, walk, argv...)
		if result.Text != c.output || details.Stop != harnessRgReadLimit || details.ExitCode != c.exit {
			t.Errorf("%q output %q, want %q, details %+v", argv, result.Text, c.output, details)
		}
	}

	result, details := harnessGnuGrepTestCall(t, ctx, settings, walk, "--ur-max-read=33", "-f", "missing-pattern", "a")
	if !strings.Contains(result.Text, "exceeds four times") || strings.Contains(result.Text, "missing-pattern") || details.ExitCode != 2 {
		t.Fatalf("over-wide allowance: %q, details %+v", result.Text, details)
	}
}

// Exhaustion while resolving -f yields a trusted read-limit stop; a smaller file cap is a command error.
func TestHarnessGnuGrepPatternReadAllowance(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"first": "a\n", "second": "hit\n", "data": "hit\n"})
	ctx := harnessGrepTestContext(t, workspace)
	settings := DefaultHarnessSettings()
	walk := defaultHarnessRgSettings()
	walk.readByteCount = 5
	result, details := harnessGnuGrepTestCall(t, ctx, settings, walk, "-f", "first", "-f", "second", "data", "missing")
	const stop = "[sidecar] grep stopped at the workspace read limit. Narrow the workspace paths.\nexit 1 (no match)\n"
	if result.Text != stop || details.Stop != harnessRgReadLimit || details.ExitCode != 1 {
		t.Fatalf("pattern read allowance: %q, want %q, details %+v", result.Text, stop, details)
	}
	settings.GrepFileByteCount = 3
	result, details = harnessGnuGrepTestCall(t, ctx, settings, walk, "-f", "first", "-f", "second", "data")
	if !strings.Contains(result.Text, "pattern file \"second\"") || !strings.Contains(result.Text, "file byte limit") ||
		details.Stop != "" || details.ExitCode != 2 {
		t.Fatalf("pattern per-file limit: %q, details %+v", result.Text, details)
	}
}

// An individual oversized body reports an error, leaving the shared allowance available to the next path.
func TestHarnessGnuGrepPerFileLimit(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"large": "hit\nmore\n", "small": "hit\n"})
	settings := DefaultHarnessSettings()
	settings.GrepFileByteCount = 4
	result, details := harnessGnuGrepTestCall(t, harnessGrepTestContext(t, workspace), settings, defaultHarnessRgSettings(),
		"hit", "large", "small")
	const want = "small:hit\ngrep: large: file byte limit reached\nexit 2\n"
	if result.Text != want || details.ExitCode != 2 || details.Stop != "" {
		t.Fatalf("per-file limit: %q, want %q, details %+v", result.Text, want, details)
	}
}

// Whole records compete for the same bounded result and invalid bytes charge their model-visible length.
func TestHarnessGnuGrepResultAllowance(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"raw": "x\xff\n"})
	const stop = "[sidecar] grep stopped at the output byte limit. Narrow the workspace paths.\n"
	for _, c := range []struct {
		room int
		want string
	}{
		{room: 4, want: stop},
		{room: 5, want: "x\xff\n" + stop},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessGnuGrepFooterBytes + c.room
		result, details := harnessGnuGrepTestCall(t, harnessGrepTestContext(t, workspace), settings, defaultHarnessRgSettings(),
			"-ahF", "x", "raw", "missing")
		if result.Text != c.want || details.ExitCode != 0 || details.Stop != harnessRgOutputLimit {
			t.Errorf("room %d output %q, want %q, details %+v", c.room, result.Text, c.want, details)
		}
		wire, err := json.Marshal(result.Text)
		if err != nil {
			t.Fatal(err)
		}
		var modelText string
		if err := json.Unmarshal(wire, &modelText); err != nil || len(modelText) > settings.OutputByteCount {
			t.Errorf("room %d model text %q, limit %d, %v", c.room, modelText, settings.OutputByteCount, err)
		}
	}
}

// The Harness validates the complete invocation and its path authority before reading any pattern files.
func TestHarnessGnuGrepAuthorityPreflight(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"file": "hit\n"})
	ctx := harnessGrepTestContext(t, workspace)
	for _, c := range []struct {
		argv []string
		want string
	}{
		{argv: []string{"-f", "absent-pattern", "file", "ur://example/opaque"}, want: "authorized EVS search"},
		{argv: []string{"-f", "ur://example/opaque", "-f", "absent-pattern", "file"}, want: "authorized EVS search"},
		{argv: []string{"-f", "absent-pattern", "--ur-untrusted=include", "file"}, want: "untrusted inclusion"},
		{argv: []string{"-f", "absent-pattern", "../opaque"}, want: "a .. component"},
		{argv: []string{"-dskip", "-f", "absent-pattern", "../opaque"}, want: "a .. component"},
		{argv: []string{"-f", "absent-pattern", ".git/opaque"}, want: "a .git component"},
	} {
		result, details := harnessGnuGrepTestCall(t, ctx, DefaultHarnessSettings(), defaultHarnessRgSettings(), c.argv...)
		if !strings.Contains(result.Text, c.want) || strings.Contains(result.Text, "absent-pattern") ||
			strings.Contains(result.Text, "opaque") || details.ExitCode != 2 {
			t.Errorf("%q output %q, details %+v", c.argv, result.Text, details)
		}
	}
	// GNU can open an earlier -f during argv parsing. Workspace operation starts only after Harness preflight.
	harnessGnuGrepCheck(t, workspace, "grep: invalid argument \"open\" for --directories, expected read, recurse or skip\nexit 1\n",
		1, "-f", "missing-pattern", "file", "-dopen")
}

// Plain grep and -r follow named aliases on the rooted leg. Only -R follows discovered aliases.
func TestHarnessGnuGrepRootedLinkModes(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"tree/real.txt": "hit\n"})
	if !rgWalkWorkspaceLinksSupported {
		const want = "grep: -R requires rooted symbolic-link resolution\nexit 2\n"
		harnessGnuGrepCheck(t, workspace, want, 2, "-R", "-f", "absent-pattern", "tree")
		harnessGnuGrepCheck(t, workspace, "tree/real.txt:hit\n", 0, "-r", "hit", "tree")
		return
	}
	for _, link := range []struct{ target, name string }{
		{target: "tree/real.txt", name: "shortcut"},
		{target: "real.txt", name: "tree/alias.txt"},
	} {
		if err := workspace.root.Symlink(link.target, link.name); err != nil {
			t.Fatal(err)
		}
	}
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "hit", "shortcut")
	harnessGnuGrepCheck(t, workspace, "hit\n", 0, "-r", "hit", "shortcut")
	harnessGnuGrepCheck(t, workspace, "shortcut\nexit 1 (no match)\n", 1, "-L", "-m0", "hit", "shortcut")
	harnessGnuGrepCheck(t, workspace, "tree/real.txt:hit\n", 0, "-r", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, "tree/alias.txt:hit\n", 0, "-R", "--include=alias*", "hit", "tree")
}

// The directory action and sticky -R link policy reach the rooted walker independently.
func TestHarnessGnuGrepDirectoryLinkModes(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"tree/real": "hit real\n", "alias-target": "hit alias\n"})
	const noMatch = "exit 1 (no match)\n"
	const physical = "tree/real:hit real\n"
	const logical = "tree/alias:hit alias\n" + physical
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-R", "-dskip", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, "grep: tree: Is a directory\nexit 2\n", 2, "-R", "-dread", "hit", "tree")
	if !rgWalkWorkspaceLinksSupported {
		const refusal = "grep: -R requires rooted symbolic-link resolution\nexit 2\n"
		harnessGnuGrepCheck(t, workspace, refusal, 2, "-R", "-dskip", "-drec", "-f", "missing-pattern", "tree")
		return
	}
	for _, link := range []struct{ target, name string }{
		{target: "../alias-target", name: "tree/alias"},
		{target: "alias-target", name: "named-file"},
		{target: "tree", name: "named-tree"},
	} {
		if err := workspace.root.Symlink(link.target, link.name); err != nil {
			t.Fatal(err)
		}
	}
	harnessGnuGrepCheck(t, workspace, "hit alias\n", 0, "-R", "-dskip", "hit", "named-file")
	harnessGnuGrepCheck(t, workspace, noMatch, 1, "-dskip", "hit", "named-tree")
	harnessGnuGrepCheck(t, workspace, "named-tree/real:hit real\n", 0, "-drec", "hit", "named-tree")
	harnessGnuGrepCheck(t, workspace, physical, 0, "-r", "-dread", "-drec", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, logical, 0, "-R", "-dread", "-r", "hit", "tree")
	harnessGnuGrepCheck(t, workspace, logical, 0, "-R", "-dskip", "-drec", "hit", "tree")
}

// A rooted recursive cycle is a warning, while dangling targets and link chains remain ordered path errors.
func TestHarnessGnuGrepRootedLinkIssues(t *testing.T) {
	if !rgWalkWorkspaceLinksSupported {
		t.Skip("rooted link traversal is unavailable")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"cycle/leaf": "hit\n", "directory/file": "hit\n"})
	for _, link := range []struct{ target, name string }{
		{target: ".", name: "cycle/up"},
		{target: "bad", name: "directory/other"},
		{target: "loop", name: "loop"},
		{target: "../opaque-target", name: "outside"},
	} {
		if err := workspace.root.Symlink(link.target, link.name); err != nil {
			t.Fatal(err)
		}
	}
	harnessGnuGrepCheck(t, workspace, "grep: cycle/up: warning: recursive directory loop\nexit 1 (no match)\n", 1, "-R", "absent", "cycle")
	harnessGnuGrepCheck(t, workspace, "exit 1 (no match)\n", 1, "-Rs", "absent", "cycle")
	harnessGnuGrepCheck(t, workspace, "directory/file:hit\ngrep: directory/other: No such file or directory\nexit 2\n", 2,
		"-R", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, "directory/file:hit\n", 0, "-R", "--exclude=other", "hit", "directory")
	harnessGnuGrepCheck(t, workspace, "grep: loop: Too many levels of symbolic links\nexit 2\n", 2, "hit", "loop")
	result, details := harnessGnuGrepTestCall(t, harnessGrepTestContext(t, workspace), DefaultHarnessSettings(),
		defaultHarnessRgSettings(), "hit", "outside")
	if details.ExitCode != 2 || strings.Contains(result.Text, "opaque-target") || strings.Contains(result.Text, workspace.HostPath()) {
		t.Fatalf("escaping alias: %q, details %+v", result.Text, details)
	}
}

// The private adapter uses an authorized live call and never dispatches a Pi-shaped invocation.
func TestHarnessGnuGrepCallLifetimeAndShape(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"f": "hit\n"})
	settings := DefaultHarnessSettings()
	search := defaultHarnessRgSettings()
	const input = `{"args":["hit","f"]}`
	if result, err := harnessExecuteGnuGrep(t.Context(), []byte(input), settings, search, defaultRgGnuSettings()); err == nil || result != nil {
		t.Fatalf("call without workspace: %+v, %v", result, err)
	}
	ctx := harnessGrepTestContext(t, workspace)
	if result, err := harnessExecuteGnuGrep(ctx, []byte(`{"pattern":"hit","path":"f"}`), settings, search, defaultRgGnuSettings()); err == nil || result != nil {
		t.Fatalf("Pi envelope on GNU path: %+v, %v", result, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if result, err := harnessExecuteGnuGrep(cancelled, []byte(input), settings, search, defaultRgGnuSettings()); !errors.Is(err, context.Canceled) || result != nil {
		t.Fatalf("cancelled call: %+v, %v", result, err)
	}
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	if result, err := harnessExecuteGnuGrep(ctx, []byte(input), settings, search, defaultRgGnuSettings()); !errors.Is(err, ErrHarnessWorkspaceRemoved) || result != nil {
		t.Fatalf("revoked workspace: %+v, %v", result, err)
	}
}

// The alias reads GNU grep's limits and its pattern-file bound from its settings (QD-702), and a non-positive one
// refuses the call before any file is read.
func TestHarnessGnuGrepSettingsBoundTheAlias(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"f": "hit\n", "patterns": "a\nb\nc\n"})
	ctx := harnessGrepTestContext(t, workspace)
	settings := DefaultHarnessSettings()
	search := defaultHarnessRgSettings()
	for _, change := range []func(*rgGnuSettings){
		func(gnu *rgGnuSettings) { gnu.MaxFilePatternCount = 0 },
		func(gnu *rgGnuSettings) { gnu.MaxIntervalCount = 0 },
		func(gnu *rgGnuSettings) { gnu.MaxClassNameByteCount = 1 },
		func(gnu *rgGnuSettings) { gnu.MinFillByteCount = 0 },
	} {
		gnu := defaultRgGnuSettings()
		change(&gnu)
		if result, err := harnessExecuteGnuGrep(ctx, []byte(`{"args":["hit","f"]}`), settings, search, gnu); err == nil || result != nil {
			t.Errorf("settings %+v: %+v, %v", gnu, result, err)
		}
	}

	gnu := defaultRgGnuSettings()
	gnu.MaxFilePatternCount = 2
	result, err := harnessExecuteGnuGrep(ctx, []byte(`{"args":["-f","patterns","f"]}`), settings, search, gnu)
	if err != nil || result == nil || result.Text != "grep: pattern files exceed 2 patterns\nexit 2\n" {
		t.Errorf("pattern-file bound: %+v, %v", result, err)
	}
	gnu.MaxFilePatternCount = 3
	result, err = harnessExecuteGnuGrep(ctx, []byte(`{"args":["-f","patterns","f"]}`), settings, search, gnu)
	if err != nil || result == nil || strings.Contains(result.Text, "exceed") {
		t.Errorf("pattern files at the bound: %+v, %v", result, err)
	}

	gnu = defaultRgGnuSettings()
	gnu.MaxIntervalCount = 3
	options := rgGnuPatternOptions{Mode: rgGnuExtended}
	if _, err := rgCompileGnuPatterns(t.Context(), []string{"x{3}"}, options, defaultRgPatternSettings(), gnu); err != nil {
		t.Errorf("interval at the bound: %v", err)
	}
	_, err = rgCompileGnuPatterns(t.Context(), []string{"x{4}"}, options, defaultRgPatternSettings(), gnu)
	var diagnostic *rgPatternError
	if !errors.As(err, &diagnostic) || !strings.Contains(diagnostic.Reason, "interval limit") {
		t.Errorf("interval past the bound: %v", err)
	}

	// fnmatch reads a class name past the bound as an invalid bracket, which matches nothing.
	alpha := []rgGnuPathFilter{{Kind: rgGnuIncludeFile, Glob: "[[:alpha:]]"}}
	for _, c := range []struct {
		bound int
		want  bool
	}{{bound: defaultRgGnuSettings().MaxClassNameByteCount, want: true}, {bound: 6, want: true}, {bound: 5, want: false}} {
		gnu = defaultRgGnuSettings()
		gnu.MaxClassNameByteCount = c.bound
		filter, err := harnessGnuGrepFilter(t.Context(), alpha, gnu)
		if err != nil {
			t.Fatal(err)
		}
		if got := filter(rgWalkCandidate{Name: "a"}); got != c.want {
			t.Errorf("[[:alpha:]] with a %d-byte class name bound matched %v, want %v", c.bound, got, c.want)
		}
	}

	gnu = defaultRgGnuSettings()
	gnu.MinFillByteCount = 1
	args, err := rgParseGnuArgs([]string{"hit", "f"}, defaultRgArgsSettings())
	if err != nil {
		t.Fatal(err)
	}
	program, err := rgCompileGnuPatterns(t.Context(), []string{"hit"}, rgGnuPatternOptions{}, defaultRgPatternSettings(), gnu)
	if err != nil {
		t.Fatal(err)
	}
	if printer := newRgPrintGnuOutput(t.Context(), args, []string{"hit"}, program, false, gnu, nil, nil); printer.fillByteCount != os.Getpagesize() {
		t.Errorf("one-byte fill rounds to %d, want the page size %d", printer.fillByteCount, os.Getpagesize())
	}
}
