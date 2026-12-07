//go:build !ios_extension

// Exercises the command-line glob grammar, decision order and context handling.

package sidecar

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// Covers literal and regexp decisions and the reference byte-oriented glob grammar.
func TestRgWalkGlobOverrideGrammar(t *testing.T) {
	for _, cell := range []struct {
		globs       []string
		path        string
		isDirectory bool
		want        rgWalkIgnoreMatch
	}{
		{globs: []string{"# comment", "", "\u2003"}},
		{globs: []string{"!*.go"}, path: "src/plain.txt", want: rgWalkIgnoreUnmatched},
		{globs: []string{"*.go"}, path: "src/plain.txt", want: rgWalkIgnoreExclude},
		{globs: []string{"*.go"}, path: "src", isDirectory: true, want: rgWalkIgnoreUnmatched},
		{globs: []string{"*.go", "!*.go"}, path: "src/plain.txt", want: rgWalkIgnoreExclude},
		{globs: []string{"dir/"}, path: "nest/dir", isDirectory: true, want: rgWalkIgnoreInclude},
		{globs: []string{"dir/"}, path: "nest/dir", want: rgWalkIgnoreExclude},
		{globs: []string{"dir/**"}, path: "dir", isDirectory: true, want: rgWalkIgnoreUnmatched},
		{globs: []string{"dir/**"}, path: "dir/sub", isDirectory: true, want: rgWalkIgnoreInclude},
		{globs: []string{"{*.go,*.txt}"}, path: "src/leaf.txt", want: rgWalkIgnoreInclude},
		{globs: []string{`\!top.go`, `\#top.go`, "# non-rule"}, path: "src/#top.go", want: rgWalkIgnoreInclude},
		{globs: []string{`\!top.go`, `\#top.go`}, path: "src/!top.go", want: rgWalkIgnoreInclude},
		{globs: []string{`paren\{.go`}, path: "paren{.go", want: rgWalkIgnoreInclude},
		{globs: []string{"src/line\nbreak.go"}, path: "src/line\nbreak.go", want: rgWalkIgnoreInclude},
		{globs: []string{"\ufeffmark"}, path: "src/\ufeffmark", want: rgWalkIgnoreInclude},
		{globs: []string{"src/?.go"}, path: "src/π.go", want: rgWalkIgnoreExclude},
		{globs: []string{"src/??.go"}, path: "src/π.go", want: rgWalkIgnoreInclude},
		{globs: []string{"src/[π][π].go"}, path: "src/π.go", want: rgWalkIgnoreInclude},
		{globs: []string{"src/?.go"}, path: "src/\xff.go", want: rgWalkIgnoreInclude},
		{globs: []string{`src/space\ `}, path: "src/space ", want: rgWalkIgnoreInclude},
		{globs: []string{"src/space "}, path: "src/space ", want: rgWalkIgnoreExclude},
		{globs: []string{"/src/leaf", "!l?af"}, path: "src/leaf", want: rgWalkIgnoreExclude},
		{globs: []string{"!l?af", "/src/leaf"}, path: "src/leaf", want: rgWalkIgnoreInclude},
		{globs: []string{"leaf", "!src/leaf", "src/leaf/"}, path: "src/leaf", isDirectory: true, want: rgWalkIgnoreInclude},
		{globs: []string{"leaf", "!src/leaf", "src/leaf/"}, path: "src/leaf", want: rgWalkIgnoreExclude},
		{globs: []string{"!"}, path: "src/leaf", want: rgWalkIgnoreExclude},
		{globs: []string{"/"}, path: "src/leaf", want: rgWalkIgnoreExclude},
	} {
		overrides, issue, err := rgCompileGlobOverrides(t.Context(), cell.globs)
		if err != nil || issue != nil {
			t.Fatalf("globs %q returned issue %+v, error %v", cell.globs, issue, err)
		}
		if cell.path == "" {
			if overrides != nil {
				t.Errorf("comments and empty globs %q produced a match set", cell.globs)
			}
			continue
		}
		if overrides == nil {
			t.Errorf("globs %q produced no match set", cell.globs)
			continue
		}
		match, err := overrides.match(t.Context(), cell.path, cell.isDirectory)
		if err != nil || match != cell.want {
			t.Errorf("globs %q on %q (directory %t) returned %v, %v, want %v", cell.globs, cell.path, cell.isDirectory, match, err, cell.want)
		}
	}
}

// Distinguishes CLI syntax errors from ordered regex-set build failures and loose ignore-file classes.
func TestRgWalkGlobOverrideDiagnostics(t *testing.T) {
	deep := strings.Repeat("{x,", 125) + "x" + strings.Repeat("}", 125)
	wrapped := `(?-u)^(?:/?|.*/)` + strings.Repeat("(?:x|", 125) + "x" + strings.Repeat(")", 125) + `\.txt$`
	for _, cell := range []struct {
		globs   []string
		glob    string
		message string
	}{
		{globs: []string{"ab[c"}, glob: "ab[c", message: "unclosed character class; missing ']'"},
		{globs: []string{"[z-a"}, glob: "[z-a", message: "invalid range; 'z' > 'a'"},
		{globs: []string{"{unfinished"}, glob: "{unfinished", message: "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)"},
		{globs: []string{"a?b", deep}, message: "error parsing pattern 1"},
		{globs: []string{"a?b", deep, deep + ".txt"}, glob: wrapped, message: "error parsing pattern 0"},
		{globs: []string{deep, "["}, glob: "[", message: "unclosed character class; missing ']'"},
	} {
		overrides, issue, err := rgCompileGlobOverrides(t.Context(), cell.globs)
		if overrides != nil || issue == nil || issue.Glob != cell.glob || issue.Message != cell.message || err != nil {
			t.Errorf("globs %q returned matcher %t, issue %+v, error %v", cell.globs, overrides != nil, issue, err)
		}
	}
	loose, ok := newRgWalkIgnore(false, rgWalkIgnoreFiles{RgIgnore: []byte("ab[c\n")}, nil)
	if !ok || loose.match("ab[c", false) != rgWalkIgnoreExclude {
		t.Fatal("an unclosed class in an ignore file must still be literal")
	}
}

// Compiles the last literal once and polls cancellation between fallback expressions during matching.
func TestRgWalkGlobOverrideBoundsAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	globs := []string{"literal", "!literal", "literal"}
	for index := range 64 {
		globs = append(globs, "a?absent"+strconv.Itoa(index))
	}
	overrides, issue, err := rgCompileGlobOverrides(t.Context(), globs)
	if err != nil || issue != nil || overrides == nil || len(overrides.literals) != 1 {
		t.Fatalf("glob compilation returned matcher %t, issue %+v, error %v", overrides != nil, issue, err)
	}
	scan := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 20}
	if match, err := overrides.match(scan, "present", false); match != rgWalkIgnoreUnmatched || !errors.Is(err, context.Canceled) {
		t.Fatalf("glob match continued after cancellation: %v, %v", match, err)
	}
	if matcher, issue, err := rgCompileGlobOverrides(ctx, globs); matcher != nil || issue != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("glob compilation continued after cancellation: matcher %t, issue %+v, error %v", matcher != nil, issue, err)
	}
	if match, err := overrides.match(t.Context(), "literal", false); match != rgWalkIgnoreInclude || err != nil {
		t.Fatalf("the last reused literal returned %v, %v", match, err)
	}
}
