//go:build !ios_extension

// Ignore decisions from the ripgrep 15.2.0 reference, exercised with in-memory directory entries and rule files.

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// Collects the structured diagnostics in a synthetic fixture with no output cap.
type rgWalkIgnoreTestIssues []rgWalkIgnoreIssue

// Records the next issue and continues parsing.
func (self *rgWalkIgnoreTestIssues) visit(issue rgWalkIgnoreIssue) bool {
	*self = append(*self, issue)
	return true
}

// Walks the fixture's candidate paths, entering each directory after its parent's decision.
func rgWalkIgnoreTestVisiblePaths(t *testing.T, fixture string, paths []string, filesByDirectory map[string]rgWalkIgnoreFiles, noIgnore bool) string {
	t.Helper()
	var issues rgWalkIgnoreTestIssues
	root, complete := newRgWalkIgnore(noIgnore, filesByDirectory[""], issues.visit)
	if !complete || len(issues) != 0 {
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
				savedScope, complete = scope.enter(name, filesByDirectory[base], issues.visit)
				if !complete || len(issues) != 0 {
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
		{name: "brace", lines: "{a,b}\n", paths: []string{"a", "b", "{a,b}"}, visible: "control.keep\n{a,b}\n"},
		{name: "unclosed-class", lines: "[x\n", paths: []string{"[x", "x"}, visible: "control.keep\nx\n"},
		{name: "class-slash", lines: "a[/]b\n", paths: []string{"a/b", "ab"}, visible: "ab\ncontrol.keep\n"},
		{name: "escape-dir-mark", lines: "folder\\/\n", paths: []string{"folder/x", "other"}, visible: "control.keep\nother\n"},
		{name: "unicode-trailing-space", lines: "word\u2003\n", paths: []string{"word", "word\u2003"}, visible: "control.keep\nword\u2003\n"},
		{name: "invalid-utf8-line", lines: "a\n\xff\nb\n", paths: []string{"a", "b", "c"}, visible: "b\nc\ncontrol.keep\n"},
		{name: "byte-qmark", lines: "?\n", paths: []string{"a", "é", "xx"}, visible: "control.keep\nxx\né\n"},
		{name: "double-star", lines: "a/**/b\n", paths: []string{"a/b", "a/c/b", "x/a/b"}, visible: "control.keep\nx/a/b\n"},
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
	var issues rgWalkIgnoreTestIssues
	root, rootComplete := newRgWalkIgnore(false, rgWalkIgnoreFiles{
		RgIgnore:  []byte("!rescued\n!inner/.hidden\n/rooted\nbuild/**\nblocked/\n!blocked/x\n"),
		Ignore:    []byte("first\n!first\nouter\n"),
		GitIgnore: []byte("outergit\n"),
		GitRoot:   true,
	}, issues.visit)
	inner, innerComplete := root.enter("inner", rgWalkIgnoreFiles{
		Ignore:    []byte("rescued\n!outer\n/local\n"),
		GitIgnore: []byte("innergit\n"),
		GitRoot:   true,
	}, issues.visit)
	deep, deepComplete := inner.enter("deep", rgWalkIgnoreFiles{}, issues.visit)
	sibling, siblingComplete := root.enter("sibling", rgWalkIgnoreFiles{}, issues.visit)
	build, buildComplete := root.enter("build", rgWalkIgnoreFiles{}, issues.visit)
	if !rootComplete || !innerComplete || !deepComplete || !siblingComplete || !buildComplete || len(issues) != 0 {
		t.Fatalf("ignore issues: %v", issues)
	}
	for _, c := range []struct {
		scope       rgWalkIgnore
		name        string
		isDirectory bool
		want        rgWalkIgnoreMatch
	}{
		{scope: root, name: "rooted", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: inner, name: "rooted", isDirectory: false, want: rgWalkIgnoreUnmatched},
		{scope: inner, name: "local", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: deep, name: "local", isDirectory: false, want: rgWalkIgnoreUnmatched},
		{scope: root, name: "rescued", isDirectory: false, want: rgWalkIgnoreInclude},
		{scope: inner, name: "rescued", isDirectory: false, want: rgWalkIgnoreInclude},
		{scope: inner, name: ".hidden", isDirectory: false, want: rgWalkIgnoreInclude},
		{scope: root, name: "outer", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: inner, name: "outer", isDirectory: false, want: rgWalkIgnoreInclude},
		{scope: inner, name: "outergit", isDirectory: false, want: rgWalkIgnoreUnmatched},
		{scope: inner, name: "innergit", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: deep, name: "innergit", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: sibling, name: "outergit", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: sibling, name: "innergit", isDirectory: false, want: rgWalkIgnoreUnmatched},
		{scope: root, name: "first", isDirectory: false, want: rgWalkIgnoreInclude},
		{scope: root, name: "build", isDirectory: true, want: rgWalkIgnoreUnmatched},
		{scope: build, name: "x", isDirectory: false, want: rgWalkIgnoreExclude},
		{scope: root, name: "blocked", isDirectory: true, want: rgWalkIgnoreExclude},
		{scope: root, name: "blocked", isDirectory: false, want: rgWalkIgnoreUnmatched},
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
	var issues rgWalkIgnoreTestIssues
	root, complete := newRgWalkIgnore(false, files, issues.visit)
	wantIssues := []rgWalkIgnoreIssue{
		{File: ".rgignore", Line: 2, Glob: "[z-a]", Message: "invalid range; 'z' > 'a'"},
		{File: ".rgignore", Line: 3, Glob: "{missing", Message: "unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)"},
		{File: ".rgignore", Line: 4, Glob: `trail\`, Message: `dangling '\'`},
	}
	if !complete || !slices.Equal(issues, wantIssues) {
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
	var bypassIssues rgWalkIgnoreTestIssues
	bypassed, complete := newRgWalkIgnore(true, files, bypassIssues.visit)
	if !complete || len(bypassIssues) != 0 {
		t.Errorf("bypassed rules gave issues %v", bypassIssues)
	}
	for _, name := range []string{"#literal", "ignored", "git-ignored"} {
		if got := bypassed.match(name, false); got != rgWalkIgnoreUnmatched {
			t.Errorf("bypassed rule for %q matched %d", name, got)
		}
	}
}

// Checks the matching and diagnostic effects independently for the reference's mixed .gitignore file.
// Receipt SHA-256: e63700e79fe67105aa35ed0cc38cf02465b98431edf8cd3d34c55a58165d024f.
func TestRgWalkIgnoreGitDiagnosticsOutsideRepository(t *testing.T) {
	wantIssues := []rgWalkIgnoreIssue{{
		File: ".gitignore", Line: 1, Glob: "[z-a]", Message: "invalid range; 'z' > 'a'",
	}}
	for _, c := range []struct {
		name     string
		gitRoot  bool
		noIgnore bool
		match    rgWalkIgnoreMatch
		issues   []rgWalkIgnoreIssue
	}{
		{name: "outside", match: rgWalkIgnoreUnmatched, issues: wantIssues},
		{name: "inside", gitRoot: true, match: rgWalkIgnoreExclude, issues: wantIssues},
		{name: "bypassed", noIgnore: true, match: rgWalkIgnoreUnmatched},
	} {
		var issues rgWalkIgnoreTestIssues
		root, complete := newRgWalkIgnore(c.noIgnore, rgWalkIgnoreFiles{
			GitIgnore: []byte("[z-a]\nname\n"),
			GitRoot:   c.gitRoot,
		}, issues.visit)
		if !complete || !slices.Equal(issues, c.issues) {
			t.Errorf("%s issues: %v, want %v", c.name, issues, c.issues)
		}
		if got := root.match("name", false); got != c.match {
			t.Errorf("%s match = %d, want %d", c.name, got, c.match)
		}
		if !c.gitRoot && root.rules[rgWalkIgnoreGitFamily] != nil {
			t.Errorf("%s retained inactive rules", c.name)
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
	var issues rgWalkIgnoreTestIssues
	root, complete := newRgWalkIgnore(false, rgWalkIgnoreFiles{RgIgnore: []byte("é/a\n???\n")}, issues.visit)
	if !complete || len(issues) != 0 {
		t.Fatalf("root ignore issues: %v", issues)
	}
	content := []byte("/é\n")
	child, complete := root.enter("é", rgWalkIgnoreFiles{RgIgnore: content}, issues.visit)
	if !complete || len(issues) != 0 {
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

// A full diagnostic budget stops before a subsequent rule or file and leaves no partial scope.
func TestRgWalkIgnoreStopsAtDiagnosticLimit(t *testing.T) {
	var seen rgWalkIgnoreTestIssues
	root, complete := newRgWalkIgnore(false, rgWalkIgnoreFiles{
		RgIgnore: []byte("earlier\n{first\n{second\n" + strings.Repeat("{later\n", 256)),
		Ignore:   []byte("{later-file\n"),
	}, func(issue rgWalkIgnoreIssue) bool {
		seen.visit(issue)
		return len(seen) < 2
	})
	if complete || root.match("earlier", false) != rgWalkIgnoreUnmatched {
		t.Errorf("stopped parse returned a scope or completion")
	}
	if len(seen) != 2 || seen[0].Line != 2 || seen[1].Line != 3 || seen[1].Glob != "{second" {
		t.Errorf("visited issues: %v", seen)
	}
}

// Identical rules keep the precedence of their last occurrence, with separate directory-only rules.
func TestRgWalkIgnoreDeduplicatesRules(t *testing.T) {
	var issues rgWalkIgnoreTestIssues
	root, complete := newRgWalkIgnore(false, rgWalkIgnoreFiles{
		RgIgnore: []byte("item\n!it*\n" + strings.Repeat("item\n", 256) + "folder/\n!folder\nfolder/\n"),
	}, issues.visit)
	if !complete || len(issues) != 0 {
		t.Fatalf("ignore issues: %v", issues)
	}
	if rules := root.rules[rgWalkIgnoreRgFamily]; rules == nil || len(rules.patterns) != 4 {
		t.Fatalf("expected four distinct rules, got %v", rules)
	}
	for _, c := range []struct {
		name        string
		isDirectory bool
		want        rgWalkIgnoreMatch
	}{
		{name: "item", isDirectory: false, want: rgWalkIgnoreExclude},
		{name: "iteration", isDirectory: false, want: rgWalkIgnoreInclude},
		{name: "folder", isDirectory: false, want: rgWalkIgnoreInclude},
		{name: "folder", isDirectory: true, want: rgWalkIgnoreExclude},
	} {
		if got := root.match(c.name, c.isDirectory); got != c.want {
			t.Errorf("entry %q directory=%v: match %d, want %d", c.name, c.isDirectory, got, c.want)
		}
	}
}

// The reference accepts depths at its AST limit and discards the entire file above it.
// Receipt SHA-256: bed558f3c30bc0c90ccfc7c13f48d8e64ba47f51cc6e168dac7ac7bba70c17ca.
func TestRgWalkIgnoreReferenceNestingBoundary(t *testing.T) {
	for _, c := range []struct {
		closing string
		nesting int
		fails   bool
	}{
		{closing: ",z}", nesting: 122, fails: false}, {closing: ",z}", nesting: 123, fails: false}, {closing: ",z}", nesting: 124, fails: false}, {closing: ",z}", nesting: 125, fails: true}, {closing: ",z}", nesting: 126, fails: true},
		{closing: "}", nesting: 247, fails: false}, {closing: "}", nesting: 248, fails: false}, {closing: "}", nesting: 249, fails: false}, {closing: "}", nesting: 250, fails: true}, {closing: "}", nesting: 251, fails: true},
	} {
		glob := strings.Repeat("{", c.nesting) + "x" + strings.Repeat(c.closing, c.nesting)
		var issues rgWalkIgnoreTestIssues
		root, complete := newRgWalkIgnore(false, rgWalkIgnoreFiles{
			RgIgnore: []byte("sentinel\n" + glob + "\n"),
			Ignore:   []byte("lower-family\n"),
		}, issues.visit)
		if !complete {
			t.Fatalf("%q depth %d stopped", c.closing, c.nesting)
		}
		want := rgWalkIgnoreExclude
		if c.fails {
			want = rgWalkIgnoreUnmatched
			issue := rgWalkIgnoreIssue{File: ".rgignore", Message: "error parsing pattern 0"}
			if !slices.Equal(issues, []rgWalkIgnoreIssue{issue}) {
				t.Errorf("%q depth %d issues: %v, want %v", c.closing, c.nesting, issues, issue)
			}
		} else if len(issues) != 0 {
			t.Errorf("%q depth %d issues: %v", c.closing, c.nesting, issues)
		}
		for _, name := range []string{"sentinel", "x"} {
			if got := root.match(name, false); got != want {
				t.Errorf("%q depth %d entry %q match %d, want %d", c.closing, c.nesting, name, got, want)
			}
		}
		if root.match("other", false) != rgWalkIgnoreUnmatched || root.match("lower-family", false) != rgWalkIgnoreExclude {
			t.Errorf("%q depth %d changed the behavior of other entries", c.closing, c.nesting)
		}
	}
}

// The reference numbers the combined regexp set separately and reports a failed required-extension regexp first.
// Receipt SHA-256: bf384795407188318f0b169aa95ab940d2af0275e1dddc47f647f3658a4c2cac.
func TestRgWalkIgnoreReferenceRegexpBuildDiagnostics(t *testing.T) {
	const depth = 125
	glob := strings.Repeat("{", depth) + "x" + strings.Repeat(",z}", depth)
	wantWrapped := "(?-u)^(?:/?|.*/)" + strings.Repeat("(?:", depth) + "x" + strings.Repeat("|z)", depth) + `\.ext$`
	for _, c := range []struct {
		name           string
		prefix, suffix string
		want           rgWalkIgnoreIssue
	}{
		{name: "general-first", prefix: "a?b\n", suffix: "", want: rgWalkIgnoreIssue{File: ".rgignore", Message: "error parsing pattern 1"}},
		{name: "extension", prefix: "", suffix: ".ext", want: rgWalkIgnoreIssue{File: ".rgignore", Glob: wantWrapped, Message: "error parsing pattern 0"}},
		{name: "extension-and-general", prefix: "a?b\n", suffix: ".ext", want: rgWalkIgnoreIssue{File: ".rgignore", Glob: wantWrapped, Message: "error parsing pattern 0"}},
		{name: "extension-after-failed-regex", prefix: glob + "\n", suffix: ".ext", want: rgWalkIgnoreIssue{File: ".rgignore", Glob: wantWrapped, Message: "error parsing pattern 0"}},
	} {
		var issues rgWalkIgnoreTestIssues
		root, complete := newRgWalkIgnore(false, rgWalkIgnoreFiles{
			RgIgnore: []byte("sentinel\n" + c.prefix + glob + c.suffix + "\n"),
		}, issues.visit)
		if !complete || !slices.Equal(issues, []rgWalkIgnoreIssue{c.want}) {
			t.Errorf("%s build issues: %v, want %v", c.name, issues, c.want)
		}
		for _, name := range []string{"axb", "other", "sentinel", "x", "x.ext"} {
			if got := root.match(name, false); got != rgWalkIgnoreUnmatched {
				t.Errorf("%s match-set failure retained a rule for %q", c.name, name)
			}
		}
	}
}
