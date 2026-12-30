//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The ordered GNU pattern resolver uses real Harness workspace files and the shared byte matcher.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Binds a workspace to an authorized local tool call as the normal dispatch does.
func harnessGrepTestContext(t *testing.T, workspace *harnessWorkspace) context.Context {
	t.Helper()
	call := NewHarnessCall(&HarnessCallArgs{
		Profile: HarnessProfileLocal, ToolCallId: "grep-test", ToolName: "grep", Workspace: workspace,
	})
	return harnessCallContext(t.Context(), call)
}

// Parses words using the real GNU argv grammar before a resolver test.
func harnessGrepTestCommand(t *testing.T, argv ...string) *rgGnuArgs {
	t.Helper()
	args, err := rgParseGnuArgs(argv, defaultRgArgsSettings())
	if err != nil {
		t.Fatal(err)
	}
	return args
}

// Interleaved options retain their order and read C-locale bytes without text decoding.
func TestHarnessGrepPatternsKeepSourceOrder(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"sets/a": "one\r\ntwo\n",
		".b":     "\xff\x00\nthree",
		"-":      "not read as a pattern\n",
	})
	args := harnessGrepTestCommand(t, "-F", "-e", "start", "-f", "sets\\a", "-e", "middle", "-f", ".b", "-e", "finish", "./-")
	remaining := int64(64)
	patterns, err := harnessResolveGrepPatterns(harnessGrepTestContext(t, workspace), harnessCallWorkspace, args, defaultHarnessRgSettings().walk, defaultRgGnuSettings(), 32, &remaining)
	want := []string{"start", "one\r\ntwo", "middle", "\xff\x00\nthree", "finish"}
	if err != nil || !slices.Equal(patterns, want) || remaining != 64-int64(len("one\r\ntwo\n")+len("\xff\x00\nthree")) {
		t.Fatalf("patterns %q, want %q; remaining %d, %v", patterns, want, remaining, err)
	}
	span, found := rgGnuTestSpan(t, rgGnuPatternOptions{Mode: args.PatternMode}, patterns, ":\xff\x00:", 0)
	if !found || span != (rgPatternSpan{Start: 1, End: 3}) {
		t.Fatalf("raw byte pattern produced %+v, found %v", span, found)
	}
}

// An empty file supplies no patterns. A blank record supplies an empty pattern, even at EOF.
func TestHarnessGrepPatternsDistinguishEmptyFileAndBlankLine(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"empty": "", "blank": "\n", "tail": "a\n\n"})
	for _, c := range []struct {
		name    string
		want    []string
		matches bool
	}{
		{name: "empty"},
		{name: "blank", want: []string{""}, matches: true},
		{name: "tail", want: []string{"a\n"}, matches: true},
	} {
		args := harnessGrepTestCommand(t, "-F", "-f", c.name, "data")
		remaining := int64(8)
		patterns, err := harnessResolveGrepPatterns(harnessGrepTestContext(t, workspace), harnessCallWorkspace, args, defaultHarnessRgSettings().walk, defaultRgGnuSettings(), 8, &remaining)
		if err != nil || !slices.Equal(patterns, c.want) {
			t.Fatalf("%s: patterns %q, want %q, %v", c.name, patterns, c.want, err)
		}
		_, found := rgGnuTestSpan(t, rgGnuPatternOptions{Mode: args.PatternMode}, patterns, "unmatched", 0)
		if found != c.matches {
			t.Errorf("%s: match %v, want %v", c.name, found, c.matches)
		}
	}
}

// A following search receives exactly the raw bytes left after resolving its pattern files.
func TestHarnessGrepPatternsShareRawReadBudget(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": "a\n", "b": "bb\n", "data": "value"})
	ctx := harnessGrepTestContext(t, workspace)
	args := harnessGrepTestCommand(t, "-f", "a", "-f", "b", "data")
	walk := defaultHarnessRgSettings().walk
	remaining := int64(10)
	patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 8, &remaining)
	if err != nil || !slices.Equal(patterns, []string{"a", "bb"}) || remaining != 5 {
		t.Fatalf("patterns %q, remaining %d, %v", patterns, remaining, err)
	}
	result, err := rgWalkWorkspace(ctx, workspace, args.Paths, rgWalkOptions{}, walk, func(file rgWalkFile) bool {
		content, err := file.read(remaining)
		if err != nil || string(content) != "value" {
			t.Errorf("searched bytes %q, %v", content, err)
		}
		remaining -= int64(len(content))
		return err == nil
	}, func(issue rgWalkIssue) bool {
		t.Errorf("unexpected issue %v", issue)
		return false
	})
	if err != nil || remaining != 0 || result.FileCount != 1 || result.Stop != rgWalkComplete {
		t.Fatalf("remaining %d, walk %+v, %v", remaining, result, err)
	}

	remaining = 4
	patterns, err = harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 8, &remaining)
	if !errors.Is(err, errHarnessGrepAggregateReadLimit) || !errors.Is(err, errRgWalkReadLimit) || len(patterns) != 0 || remaining != 2 {
		t.Fatalf("short shared allowance: patterns %q, remaining %d, %v", patterns, remaining, err)
	}
	remaining = 10
	patterns, err = harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 1, &remaining)
	if !errors.Is(err, errRgWalkReadLimit) || errors.Is(err, errHarnessGrepAggregateReadLimit) ||
		errors.Is(err, errHarnessGrepPatternByteLimit) || len(patterns) != 0 || remaining != 10 {
		t.Fatalf("short file allowance: patterns %q, remaining %d, %v", patterns, remaining, err)
	}
}

// The hundredth pattern is allowed across files; a later refusal still charges bytes already read.
func TestHarnessGrepPatternsCapFilesAcrossOperands(t *testing.T) {
	first, second := strings.Repeat("a\n", 60), strings.Repeat("b\n", 40)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": first, "b": second, "c": "c\n"})
	ctx := harnessGrepTestContext(t, workspace)
	walk := defaultHarnessRgSettings().walk
	remaining := int64(256)
	args := harnessGrepTestCommand(t, "-f", "a", "-e", "inline", "-f", "b", "data")
	patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 128, &remaining)
	if err != nil || !slices.Equal(patterns, []string{first[:len(first)-1], "inline", second[:len(second)-1]}) || remaining != 56 {
		t.Fatalf("100 file patterns: %q, remaining %d, %v", patterns, remaining, err)
	}
	remaining = 256
	args = harnessGrepTestCommand(t, "-f", "a", "-f", "b", "-f", "c", "data")
	patterns, err = harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 128, &remaining)
	if err == nil || !strings.Contains(err.Error(), "exceed 100 patterns") || len(patterns) != 0 || remaining != 54 {
		t.Fatalf("101 file patterns: %q, remaining %d, %v", patterns, remaining, err)
	}
}

// Inline and file patterns share the compiler's total expansion limits.
func TestHarnessGrepPatternsCapExpandedCount(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"f": "p\n"})
	ctx := harnessGrepTestContext(t, workspace)
	walk := defaultHarnessRgSettings().walk
	inline := strings.Repeat("a\n", defaultRgArgsSettings().MaxArgCount-1)
	remaining := int64(8)
	args := harnessGrepTestCommand(t, "-e", inline, "-f", "f", "data")
	patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 8, &remaining)
	if err == nil || !strings.Contains(err.Error(), "expanded patterns") || len(patterns) != 0 || remaining != 6 {
		t.Fatalf("expanded patterns count %d, remaining %d, %v", len(patterns), remaining, err)
	}
}

// The compiler byte budget excludes the final separator, while the shared read allowance includes it.
func TestHarnessGrepPatternsCapExpandedBytes(t *testing.T) {
	maxPatternBytes := defaultRgArgsSettings().MaxArgByteCount
	workspace := newHarnessTestWorkspace(t, int64(maxPatternBytes)+16)
	pattern := strings.Repeat("a", maxPatternBytes)
	for name, content := range map[string]string{"full": pattern + "\n", "extra": "xy"} {
		if _, err := workspace.WriteFile(name, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	ctx := harnessGrepTestContext(t, workspace)
	walk := defaultHarnessRgSettings().walk
	const spareBytes = 8
	readLimit := int64(maxPatternBytes) + 1 + spareBytes
	remaining := readLimit
	args := harnessGrepTestCommand(t, "-f", "full", "data")
	patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), readLimit, &remaining)
	if err != nil || !slices.Equal(patterns, []string{pattern}) || remaining != spareBytes {
		t.Fatalf("full pattern count %d, remaining %d, %v", len(patterns), remaining, err)
	}
	remaining = readLimit
	args = harnessGrepTestCommand(t, "-f", "full", "-f", "extra", "data")
	patterns, err = harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), readLimit, &remaining)
	if !errors.Is(err, errHarnessGrepPatternByteLimit) || !errors.Is(err, errRgWalkReadLimit) ||
		errors.Is(err, errHarnessGrepAggregateReadLimit) || len(patterns) != 0 || remaining != spareBytes {
		t.Fatalf("oversize pattern count %d, remaining %d, %v", len(patterns), remaining, err)
	}
}

// A request that needs another authority is stopped before reading even its first local pattern.
func TestHarnessGrepPatternsRefuseOutOfScopeBeforeReading(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"p": "a\n"})
	ctx := harnessGrepTestContext(t, workspace)
	walk := defaultHarnessRgSettings().walk
	for _, c := range []struct {
		argv []string
		want string
	}{
		{argv: []string{"-f", "p", "data", "ur://example/opaque"}, want: "authorized EVS search"},
		{argv: []string{"-f", "p", "-f", "ur://example/opaque", "data"}, want: "authorized EVS search"},
		{argv: []string{"-f", "p", "--ur-untrusted=include", "data"}, want: "untrusted inclusion"},
		{argv: []string{"-f", "p", "-f", ".GiT/opaque", "data"}, want: "a .git component"},
		{argv: []string{"-f", "p", "../opaque"}, want: "a .. component"},
		{argv: []string{"-f", "p", "/opaque"}, want: "an absolute path"},
	} {
		remaining := int64(16)
		args := harnessGrepTestCommand(t, c.argv...)
		patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "opaque") ||
			len(patterns) != 0 || remaining != 16 {
			t.Errorf("%q: patterns %q, remaining %d, want %q, got %v", c.argv, patterns, remaining, c.want, err)
		}
	}
}

// Pattern inputs never turn into directory walks, even when the search requests recursion.
func TestHarnessGrepPatternsRefuseDirectory(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"dir/p": "a\n", "dir/.ignore": "p\n"})
	ctx := harnessGrepTestContext(t, workspace)
	walk := defaultHarnessRgSettings().walk
	for _, name := range []string{".", "dir", "dir/", "dir/p/.", "dir/p\\"} {
		remaining := int64(16)
		args := harnessGrepTestCommand(t, "-R", "-f", name, "dir")
		patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
		if !errors.Is(err, errRgWalkIrregular) || len(patterns) != 0 || remaining != 16 {
			t.Errorf("%q: patterns %q, remaining %d, %v", name, patterns, remaining, err)
		}
	}
	walk.MaxDirectoryDepth = 0
	remaining := int64(16)
	args := harnessGrepTestCommand(t, "-f", "dir/p", "dir")
	patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
	if err == nil || !strings.Contains(err.Error(), "depth limit") || len(patterns) != 0 || remaining != 16 {
		t.Fatalf("depth limit: patterns %q, remaining %d, %v", patterns, remaining, err)
	}
}

// Neither a linked pattern itself nor a linked parent can supply pattern bytes.
func TestHarnessGrepPatternsRefuseLinks(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"dir/p": "a\n"})
	for _, link := range []struct{ target, name string }{
		{target: "dir/p", name: "alias"},
		{target: "dir", name: "linked"},
	} {
		if err := workspace.root.Symlink(link.target, link.name); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			t.Fatal(err)
		}
	}
	ctx := harnessGrepTestContext(t, workspace)
	walk := defaultHarnessRgSettings().walk
	for _, name := range []string{"alias", "linked/p"} {
		remaining := int64(16)
		args := harnessGrepTestCommand(t, "-R", "-f", name, "dir")
		patterns, err := harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
		if !errors.Is(err, errRgWalkIrregular) || len(patterns) != 0 || remaining != 16 {
			t.Errorf("%q: patterns %q, remaining %d, %v", name, patterns, remaining, err)
		}
	}
}

// Pattern resolution needs the call's live workspace even when no search reader has opened.
func TestHarnessGrepPatternsRequireLiveCall(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"p": "a\n"})
	args := harnessGrepTestCommand(t, "-f", "p", "data")
	walk := defaultHarnessRgSettings().walk
	remaining := int64(16)
	patterns, err := harnessResolveGrepPatterns(t.Context(), harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
	if err == nil || !strings.Contains(err.Error(), "no workspace") || len(patterns) != 0 || remaining != 16 {
		t.Fatalf("missing call: patterns %q, remaining %d, %v", patterns, remaining, err)
	}
	ctx := harnessGrepTestContext(t, workspace)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	patterns, err = harnessResolveGrepPatterns(cancelled, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
	if !errors.Is(err, context.Canceled) || len(patterns) != 0 || remaining != 16 {
		t.Fatalf("cancelled call: patterns %q, remaining %d, %v", patterns, remaining, err)
	}
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	patterns, err = harnessResolveGrepPatterns(ctx, harnessCallWorkspace, args, walk, defaultRgGnuSettings(), 16, &remaining)
	if !errors.Is(err, ErrHarnessWorkspaceRemoved) || len(patterns) != 0 || remaining != 16 {
		t.Fatalf("removed workspace: patterns %q, remaining %d, %v", patterns, remaining, err)
	}
}
