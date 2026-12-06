//go:build !ios_extension

// Ignore decisions from the ripgrep 15.2.0 reference, exercised with in-memory directory entries and rule files.

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Walks the fixture's candidate paths, entering each directory after its parent's decision.
func rgWalkIgnoreTestVisiblePaths(t *testing.T, fixture string, paths []string, filesByDirectory map[string]rgWalkIgnoreFiles, noIgnore bool) string {
	t.Helper()
	root, issues := newRgWalkIgnore(noIgnore, filesByDirectory[""])
	if len(issues) != 0 {
		t.Fatalf("%s root ignore issues: %v", fixture, issues)
	}
	scopesByDirectory := map[string]rgWalkIgnore{"": root}
	ordered := slices.Clone(paths)
	slices.Sort(ordered)
	var visible strings.Builder
	for _, filePath := range ordered {
		scope := root
		base, remaining := "", filePath
		for {
			name, rest, isDirectory := strings.Cut(remaining, "/")
			if scope.match(name, isDirectory) == rgWalkIgnoreExclude {
				break
			}
			if !isDirectory {
				visible.WriteString(filePath)
				visible.WriteByte('\n')
				break
			}
			base += name
			savedScope, ok := scopesByDirectory[base]
			if !ok {
				savedScope, issues = scope.enter(name, filesByDirectory[base])
				if len(issues) != 0 {
					t.Fatalf("%s %q ignore issues: %v", fixture, base, issues)
				}
				scopesByDirectory[base] = savedScope
			}
			scope, base, remaining = savedScope, base+"/", rest
		}
	}
	return visible.String()
}

// The eight precedence cases from the reference's --files --sort path --no-config capture.
// Receipt SHA-256: fc6d6452c75453eac10187e2e9a149cff1f54799a4a7aab6c2de31851e6f9e47.
func TestRgWalkIgnoreReferencePrecedence(t *testing.T) {
	cases := []struct {
		name     string
		root     rgWalkIgnoreFiles
		child    rgWalkIgnoreFiles
		noIgnore bool
		visible  string
	}{
		{
			name:    "rgignore-over-deeper-ignore",
			root:    rgWalkIgnoreFiles{RgIgnore: []byte("x\n")},
			child:   rgWalkIgnoreFiles{Ignore: []byte("!x\n")},
			visible: "other\n",
		},
		{
			name:    "ignore-over-deeper-gitignore",
			root:    rgWalkIgnoreFiles{Ignore: []byte("x\n"), GitRoot: true},
			child:   rgWalkIgnoreFiles{GitIgnore: []byte("!x\n")},
			visible: "other\n",
		},
		{
			name:    "deeper-same-family",
			root:    rgWalkIgnoreFiles{RgIgnore: []byte("x\n")},
			child:   rgWalkIgnoreFiles{RgIgnore: []byte("!x\n")},
			visible: "child/x\nother\n",
		},
		{
			name:    "gitignore-no-repo",
			root:    rgWalkIgnoreFiles{GitIgnore: []byte("x\n")},
			visible: "child/x\nother\nx\n",
		},
		{
			name:    "gitignore-dominant-repo",
			root:    rgWalkIgnoreFiles{GitIgnore: []byte("x\n"), GitRoot: true},
			visible: "other\n",
		},
		{
			name:    "nested-git-boundary",
			root:    rgWalkIgnoreFiles{GitIgnore: []byte("x\n"), GitRoot: true},
			child:   rgWalkIgnoreFiles{GitRoot: true},
			visible: "child/x\nother\n",
		},
		{
			name:    "nested-ignore-crosses-git-boundary",
			root:    rgWalkIgnoreFiles{Ignore: []byte("x\n"), GitRoot: true},
			child:   rgWalkIgnoreFiles{GitRoot: true},
			visible: "other\n",
		},
		{
			name:     "no-ignore",
			root:     rgWalkIgnoreFiles{RgIgnore: []byte("x\n")},
			noIgnore: true,
			visible:  "child/x\nother\nx\n",
		},
	}
	paths := []string{"child/x", "other", "x"}
	for _, c := range cases {
		filesByDirectory := map[string]rgWalkIgnoreFiles{"": c.root, "child": c.child}
		if got := rgWalkIgnoreTestVisiblePaths(t, c.name, paths, filesByDirectory, c.noIgnore); got != c.visible {
			t.Errorf("%s visible paths %q, want %q", c.name, got, c.visible)
		}
	}
}

// The eight syntax cases from the reference's --files --sort path --no-config capture.
// Receipt SHA-256: 7d81ccda3bbd4a65c55b193ad34df6137816e1fb0a98249c7f42476f5be8ee4d.
func TestRgWalkIgnoreReferenceSyntax(t *testing.T) {
	cases := []struct {
		name    string
		lines   string
		paths   []string
		visible string
	}{
		{"brace", "{a,b}\n", []string{"a", "b", "{a,b}"}, "control.keep\n{a,b}\n"},
		{"unclosed-class", "[x\n", []string{"[x", "x"}, "control.keep\nx\n"},
		{"class-slash", "a[/]b\n", []string{"a/b", "ab"}, "ab\ncontrol.keep\n"},
		{"escape-dir-mark", "folder\\/\n", []string{"folder/x", "other"}, "control.keep\nother\n"},
		{"unicode-trailing-space", "word\u2003\n", []string{"word", "word\u2003"}, "control.keep\nword\u2003\n"},
		{"invalid-utf8-line", "a\n\xff\nb\n", []string{"a", "b", "c"}, "b\nc\ncontrol.keep\n"},
		{"byte-qmark", "?\n", []string{"a", "é", "xx"}, "control.keep\nxx\né\n"},
		{"double-star", "a/**/b\n", []string{"a/b", "a/c/b", "x/a/b"}, "control.keep\nx/a/b\n"},
	}
	for _, c := range cases {
		paths := append(slices.Clone(c.paths), "control.keep")
		filesByDirectory := map[string]rgWalkIgnoreFiles{"": {RgIgnore: []byte(c.lines)}}
		if got := rgWalkIgnoreTestVisiblePaths(t, c.name, paths, filesByDirectory, false); got != c.visible {
			t.Errorf("%s visible paths %q, want %q", c.name, got, c.visible)
		}
	}
}

// Checks whitelist outcomes, path anchoring, and sibling isolation as scopes enter a nested Git repository.
func TestRgWalkIgnoreScopeDecisions(t *testing.T) {
	root, rootIssues := newRgWalkIgnore(false, rgWalkIgnoreFiles{
		RgIgnore:  []byte("!rescued\n!inner/.hidden\n/rooted\nbuild/**\nblocked/\n!blocked/x\n"),
		Ignore:    []byte("first\n!first\nouter\n"),
		GitIgnore: []byte("outergit\n"),
		GitRoot:   true,
	})
	inner, innerIssues := root.enter("inner", rgWalkIgnoreFiles{
		Ignore:    []byte("rescued\n!outer\n/local\n"),
		GitIgnore: []byte("innergit\n"),
		GitRoot:   true,
	})
	deep, deepIssues := inner.enter("deep", rgWalkIgnoreFiles{})
	sibling, siblingIssues := root.enter("sibling", rgWalkIgnoreFiles{})
	build, buildIssues := root.enter("build", rgWalkIgnoreFiles{})
	if len(rootIssues)+len(innerIssues)+len(deepIssues)+len(siblingIssues)+len(buildIssues) != 0 {
		t.Fatalf("ignore issues: %v %v %v %v %v", rootIssues, innerIssues, deepIssues, siblingIssues, buildIssues)
	}
	for _, c := range []struct {
		scope       rgWalkIgnore
		name        string
		isDirectory bool
		want        rgWalkIgnoreMatch
	}{
		{root, "rooted", false, rgWalkIgnoreExclude},
		{inner, "rooted", false, rgWalkIgnoreUnmatched},
		{inner, "local", false, rgWalkIgnoreExclude},
		{deep, "local", false, rgWalkIgnoreUnmatched},
		{root, "rescued", false, rgWalkIgnoreInclude},
		{inner, "rescued", false, rgWalkIgnoreInclude},
		{inner, ".hidden", false, rgWalkIgnoreInclude},
		{root, "outer", false, rgWalkIgnoreExclude},
		{inner, "outer", false, rgWalkIgnoreInclude},
		{inner, "outergit", false, rgWalkIgnoreUnmatched},
		{inner, "innergit", false, rgWalkIgnoreExclude},
		{deep, "innergit", false, rgWalkIgnoreExclude},
		{sibling, "outergit", false, rgWalkIgnoreExclude},
		{sibling, "innergit", false, rgWalkIgnoreUnmatched},
		{root, "first", false, rgWalkIgnoreInclude},
		{root, "build", true, rgWalkIgnoreUnmatched},
		{build, "x", false, rgWalkIgnoreExclude},
		{root, "blocked", true, rgWalkIgnoreExclude},
		{root, "blocked", false, rgWalkIgnoreUnmatched},
	} {
		if got := c.scope.match(c.name, c.isDirectory); got != c.want {
			t.Errorf("scope %q entry %q directory=%v: match %d, want %d", c.scope.base, c.name, c.isDirectory, got, c.want)
		}
	}
}

// Malformed lines leave neighboring rules live and are bypassed together with valid lines under --no-ignore.
func TestRgWalkIgnoreMalformedRules(t *testing.T) {
	files := rgWalkIgnoreFiles{
		RgIgnore:  []byte("\ufeff\ufeffbom\r\n[z-a]\n{missing\ntrail\\\nfirst\n!first\n\\#literal\n\\!literal\nspaced\\ \n"),
		Ignore:    []byte("ignored\n"),
		GitIgnore: []byte("git-ignored\n"),
		GitRoot:   true,
	}
	root, issues := newRgWalkIgnore(false, files)
	wantIssues := []rgWalkIgnoreIssue{
		{File: ".rgignore", Line: 2, Message: "error parsing glob '[z-a]': invalid range; 'z' > 'a'"},
		{File: ".rgignore", Line: 3, Message: "error parsing glob '{missing': unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)"},
		{File: ".rgignore", Line: 4, Message: `error parsing glob 'trail\': dangling '\'`},
	}
	if !slices.Equal(issues, wantIssues) {
		t.Errorf("ignore issues: %v, want %v", issues, wantIssues)
	}
	if got := root.match("first", false); got != rgWalkIgnoreInclude {
		t.Errorf("last rule match %d, want include", got)
	}
	for _, name := range []string{"bom", "#literal", "!literal", "spaced ", "ignored", "git-ignored"} {
		if got := root.match(name, false); got != rgWalkIgnoreExclude {
			t.Errorf("entry %q match %d, want exclude", name, got)
		}
	}
	bypassed, bypassIssues := newRgWalkIgnore(true, files)
	if len(bypassIssues) != 0 {
		t.Errorf("bypassed rules gave issues %v", bypassIssues)
	}
	for _, name := range []string{"#literal", "ignored", "git-ignored"} {
		if got := bypassed.match(name, false); got != rgWalkIgnoreUnmatched {
			t.Errorf("bypassed rule for %q matched %d", name, got)
		}
	}
}

// A descendant's files cannot reopen an excluded directory entry.
func TestRgWalkIgnorePrunesBeforeEntering(t *testing.T) {
	filesByDirectory := map[string]rgWalkIgnoreFiles{
		"":        {RgIgnore: []byte("blocked/\n!blocked/x\n")},
		"blocked": {RgIgnore: []byte("{unclosed\n!x\n"), GitRoot: true},
	}
	if got := rgWalkIgnoreTestVisiblePaths(t, "pruned-directory", []string{"blocked/x", "other"}, filesByDirectory, false); got != "other\n" {
		t.Errorf("visible paths %q, want other", got)
	}
}

// Validates a bytewise directory prefix and a borrowed rule buffer that is reused after entering the directory.
func TestRgWalkIgnoreBytePathsAndRuleOwnership(t *testing.T) {
	root, _ := newRgWalkIgnore(false, rgWalkIgnoreFiles{RgIgnore: []byte("é/a\n???\n")})
	content := []byte("/é\n")
	child, issues := root.enter("é", rgWalkIgnoreFiles{RgIgnore: content})
	if len(issues) != 0 {
		t.Fatalf("child ignore issues: %v", issues)
	}
	copy(content, []byte("/xx\n"))
	for _, name := range []string{"a", "é", "\xff\xfe\xfd"} {
		if got := child.match(name, false); got != rgWalkIgnoreExclude {
			t.Errorf("byte path %q match %d, want exclude", name, got)
		}
	}
	if got := child.match("xx", false); got != rgWalkIgnoreUnmatched {
		t.Errorf("overwritten pattern match %d, want unmatched", got)
	}
}
