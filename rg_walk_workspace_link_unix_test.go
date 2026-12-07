//go:build (darwin || linux) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Adds only synthetic links to a normal rooted workspace.
func rgWalkWorkspaceLinkFixture(t *testing.T, files map[string]string, links map[string]string) *harnessWorkspace {
	t.Helper()
	workspace := rgWalkWorkspaceFixture(t, files)
	for name, target := range links {
		if dir := path.Dir(name); dir != "." {
			if err := workspace.root.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := workspace.root.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	return workspace
}

// The two link modes correspond to GNU command-line following and recursive -R following.
// GNU grep 3.12 host receipt 1f10aab779c14294d51e6f5922176798753760e3fb040f6973cbeaa70683509d.
func TestRgWalkWorkspaceRootedLinkModes(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"data/needle.txt": "needle\n"}, map[string]string{
		"single": "data/needle.txt", "second": "single", "alias": "data",
		"only-links/as-file.md": "../data/needle.txt", "only-links/as-directory": "../data",
		"sibling-links/a": "../data", "sibling-links/b": "../data",
	})
	type visit struct {
		path, display    string
		explicit, prefix bool
	}
	for _, cell := range []struct {
		mode    rgWalkLinkMode
		operand string
		visits  []visit
		issue   error
	}{
		{mode: rgWalkLinksNone, operand: "single", visits: nil, issue: errRgWalkIrregular},
		{mode: rgWalkLinksNone, operand: "only-links", visits: nil, issue: nil},
		{mode: rgWalkLinksExplicit, operand: "./second", visits: []visit{{path: "second", display: "./second", explicit: true, prefix: false}}, issue: nil},
		{mode: rgWalkLinksExplicit, operand: "./alias//needle.txt", visits: []visit{{path: "alias/needle.txt", display: "./alias//needle.txt", explicit: true, prefix: false}}, issue: nil},
		{mode: rgWalkLinksExplicit, operand: "./alias/", visits: []visit{{path: "alias/needle.txt", display: "./alias/needle.txt", explicit: false, prefix: true}}, issue: nil},
		{mode: rgWalkLinksExplicit, operand: "only-links", visits: nil, issue: nil},
		{mode: rgWalkLinksAll, operand: "only-links", visits: []visit{
			{path: "only-links/as-directory/needle.txt", display: "only-links/as-directory/needle.txt", explicit: false, prefix: true},
			{path: "only-links/as-file.md", display: "only-links/as-file.md", explicit: false, prefix: true},
		}, issue: nil},
		{mode: rgWalkLinksAll, operand: "sibling-links", visits: []visit{
			{path: "sibling-links/a/needle.txt", display: "sibling-links/a/needle.txt", explicit: false, prefix: true},
			{path: "sibling-links/b/needle.txt", display: "sibling-links/b/needle.txt", explicit: false, prefix: true},
		}, issue: nil},
		{mode: rgWalkLinksExplicit, operand: "./single/", visits: nil, issue: errRgWalkNotDirectory},
		{mode: rgWalkLinksExplicit, operand: "single/extra", visits: nil, issue: errRgWalkNotDirectory},
	} {
		var visits []visit
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{cell.operand},
			rgWalkOptions{NoIgnore: true, LinkMode: cell.mode}, rgWalkTestSettings(), func(file rgWalkFile) bool {
				visits = append(visits, visit{path: file.Path, display: file.DisplayPath, explicit: file.Explicit, prefix: file.PrefixPath})
				if err := file.probe(); err != nil {
					t.Errorf("%s probe: %v", file.DisplayPath, err)
				}
				content, err := file.read(7)
				if err != nil || string(content) != "needle\n" {
					t.Errorf("%s body %q, %v", file.DisplayPath, content, err)
				}
				if content, err := file.read(6); len(content) != 0 || !errors.Is(err, errRgWalkReadLimit) {
					t.Errorf("%s short budget returned %q, %v", file.DisplayPath, content, err)
				}
				return true
			}, func(issue rgWalkIssue) bool {
				issues = append(issues, issue)
				return true
			})
		if !slices.Equal(visits, cell.visits) || err != nil || result.Stop != rgWalkComplete || result.FileCount != len(cell.visits) {
			t.Errorf("mode %d %s: visits %+v, result %+v, %v", cell.mode, cell.operand, visits, result, err)
		}
		if cell.issue == nil {
			if len(issues) != 0 {
				t.Errorf("mode %d %s: issues %+v", cell.mode, cell.operand, issues)
			}
		} else if len(issues) != 1 || issues[0].Path != cell.operand || !errors.Is(issues[0].Err, cell.issue) {
			t.Errorf("mode %d %s: issues %+v, want %v", cell.mode, cell.operand, issues, cell.issue)
		}
	}
}

// Keeps recursion cycles, broken targets and terminal directory errors distinct.
func TestRgWalkWorkspaceRootedLinkIssues(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"cycle/data": "needle\n"}, map[string]string{
		"cycle/up": ".", "broken/alias": "missing", "loop/first": "second", "loop/second": "first", "dir-alias": "cycle",
	})
	for _, cell := range []struct {
		path    string
		mode    rgWalkLinkMode
		exclude string
		only    bool
		file    string
		issue   rgWalkIssue
	}{
		{path: "cycle", mode: rgWalkLinksAll, file: "cycle/data", issue: rgWalkIssue{Path: "cycle/up", Err: errRgWalkDirectoryCycle}},
		{path: "cycle", mode: rgWalkLinksAll, file: "cycle/data", exclude: "up"},
		{path: "broken", mode: rgWalkLinksExplicit},
		{path: "broken", mode: rgWalkLinksAll, issue: rgWalkIssue{Path: "broken/alias", Err: fs.ErrNotExist}},
		{path: "broken", mode: rgWalkLinksAll, exclude: "alias"},
		{path: "broken/alias", mode: rgWalkLinksAll, exclude: "alias", issue: rgWalkIssue{Path: "broken/alias", Err: fs.ErrNotExist}},
		{path: "loop/first", mode: rgWalkLinksExplicit, issue: rgWalkIssue{Path: "loop/first", Err: errRgWalkLinkLoop}},
		{path: "dir-alias", mode: rgWalkLinksExplicit, only: true, issue: rgWalkIssue{Path: "dir-alias", Err: errRgWalkIsDirectory}},
		{path: "dir-alias", mode: rgWalkLinksExplicit, only: true, exclude: "dir-alias"},
	} {
		var files []string
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{cell.path}, rgWalkOptions{
			NoIgnore: true, LinkMode: cell.mode, FilesOnly: cell.only,
			Filter: func(candidate rgWalkCandidate) bool {
				if cell.path == "broken" && candidate.Name == "alias" && (!candidate.UnresolvedLink || candidate.IsDirectory) {
					t.Errorf("broken link candidate %+v", candidate)
				}
				return candidate.Name != cell.exclude
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if strings.Join(files, "\n") != cell.file || err != nil || result.Stop != rgWalkComplete || result.FileCount != len(files) {
			t.Errorf("walk %s excluding %s: files %q, result %+v, %v", cell.path, cell.exclude, files, result, err)
		}
		if cell.issue.Err == nil {
			if len(issues) != 0 {
				t.Errorf("walk %s excluding %s: issues %+v", cell.path, cell.exclude, issues)
			}
		} else if len(issues) != 1 || issues[0].Path != cell.issue.Path || !errors.Is(issues[0].Err, cell.issue.Err) {
			t.Errorf("walk %s excluding %s: issues %+v, want %+v", cell.path, cell.exclude, issues, cell.issue)
		}
	}
}

// Opposite physical spellings can share a logical parent safely, while root and protected names remain withheld.
func TestRgWalkWorkspaceRootedLinkContainment(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"data/hit": "needle\n"}, map[string]string{
		"relative/safe": "../data/hit", "relative/escape": "../../withheld",
		"protected": ".git/secret", "through-protected": ".git/../data/hit",
		"through-file": "data/hit/../hit", "file-slash": "data/hit/",
	})
	absolute := filepath.Join(t.TempDir(), "absolute-secret")
	if err := workspace.root.Symlink(absolute, "absolute"); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.WriteFile(".git/secret", []byte("protected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []string{"relative/escape", "absolute", "protected", "through-protected", "through-file", "file-slash", "relative/safe"}
	var visits []string
	var issues []rgWalkIssue
	result, err := rgWalkWorkspace(t.Context(), workspace, paths, rgWalkOptions{NoIgnore: true, LinkMode: rgWalkLinksExplicit},
		rgWalkTestSettings(), func(file rgWalkFile) bool {
			visits = append(visits, file.DisplayPath)
			content, err := file.read(16)
			if err != nil || string(content) != "needle\n" {
				t.Errorf("read %s returned %q, %v", file.DisplayPath, content, err)
			}
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
	if err != nil || result != (rgWalkResult{FileCount: 1}) || !slices.Equal(visits, []string{"relative/safe"}) || len(issues) != 6 {
		t.Fatalf("walk %+v, %v, visits %q, issues %+v", result, err, visits, issues)
	}
	for index, issue := range issues {
		want := ErrHarnessWorkspacePath
		if index >= 4 {
			want = errRgWalkNotDirectory
		}
		if issue.Path != paths[index] || !errors.Is(issue.Err, want) || strings.Contains(issue.Err.Error(), absolute) ||
			strings.Contains(issue.Err.Error(), "withheld") {
			t.Errorf("issue %+v, want %s with %v", issue, paths[index], want)
		}
	}
}

// The kernel-level opener must refuse an actual symlink even before its pinned-identity check.
func TestRgWalkWorkspaceRootedLinkOpenNeverFollowsSubstitution(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"directory/readable": "data\n"}, nil)
	source, err := newRgWalkWorkspaceLinkRoot(t.Context(), workspace, rgWalkTestSettings().MaxDirectoryDepth)
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	root := source.(*rgWalkWorkspaceLinkDirectory)
	before, err := root.entry(t.Context(), "directory")
	if err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.Rename("directory", "moved"); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.Symlink("moved", "directory"); err != nil {
		t.Fatal(err)
	}
	if file, err := rgWalkWorkspaceLinkOpenAt(root.frame.file, "directory", unix.O_RDONLY|unix.O_DIRECTORY); err == nil {
		file.Close()
		t.Fatal("opened a directory through a substituted symlink")
	}
	if file, err := rgWalkWorkspaceLinkOpenAt(root.frame.file, "directory/readable", unix.O_RDONLY); !errors.Is(err, ErrHarnessWorkspacePath) {
		if file != nil {
			file.Close()
		}
		t.Errorf("opened multi-component name, err %v", err)
	}
	if opened, err := root.source.openFrame(root.frame, before, false); !errors.Is(err, errRgWalkChanged) || opened != nil {
		t.Errorf("pinned directory open returned %+v, %v", opened, err)
	}
}

// Revalidates target and alias substitutions made after metadata admission and while the read lease is active.
func TestRgWalkWorkspaceRootedLinkPinRevalidation(t *testing.T) {
	for _, rename := range []string{"logical", "physical", "directory"} {
		workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{
			"directory/physical": "admitted\n", "replacement": "other\n", "substitute/physical": "other\n",
		}, map[string]string{"logical": "directory/physical"})
		var issue rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{"logical"}, rgWalkOptions{
			NoIgnore: true, LinkMode: rgWalkLinksExplicit,
			Filter: func(candidate rgWalkCandidate) bool {
				name, target := rename, "replacement"
				switch name {
				case "physical":
					name, target = "directory/physical", "../replacement"
				case "directory":
					target = "substitute"
				}
				if err := workspace.root.Rename(name, "moved"); err != nil {
					t.Fatal(err)
				}
				if err := workspace.root.Symlink(target, name); err != nil {
					t.Fatal(err)
				}
				return true
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("replaced %s but offered path %s", rename, file.DisplayPath)
			return false
		}, func(next rgWalkIssue) bool {
			issue = next
			return true
		})
		if err != nil || result != (rgWalkResult{}) || issue.Path != "logical" || !errors.Is(issue.Err, errRgWalkChanged) {
			t.Errorf("replaced %s: walk %+v, %v, issue %+v", rename, result, err, issue)
		}
	}

	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"data": "first\n", "other": "second\n"}, map[string]string{"alias": "data"})
	var escaped func(int64) ([]byte, error)
	result, err := rgWalkWorkspace(t.Context(), workspace, []string{"alias"}, rgWalkOptions{NoIgnore: true, LinkMode: rgWalkLinksExplicit},
		rgWalkTestSettings(), func(file rgWalkFile) bool {
			escaped = file.read
			if err := workspace.root.Rename("alias", "old-alias"); err != nil {
				t.Fatal(err)
			}
			if err := workspace.root.Symlink("other", "alias"); err != nil {
				t.Fatal(err)
			}
			if err := file.probe(); !errors.Is(err, errRgWalkChanged) {
				t.Errorf("changed alias probe returned %v", err)
			}
			if content, err := file.read(32); len(content) != 0 || !errors.Is(err, errRgWalkChanged) {
				t.Errorf("changed alias body %q, %v", content, err)
			}
			return false
		}, nil)
	if err != nil || result.Stop != rgWalkVisitorStopped || result.FileCount != 1 || escaped == nil {
		t.Fatalf("walk result %+v, %v", result, err)
	}
	if content, err := escaped(32); len(content) != 0 || !errors.Is(err, errRgWalkFileReadClosed) {
		t.Errorf("escaped alias reader returned %q, %v", content, err)
	}
}

// Retargeting an alias withdraws its Git marker even while the old repository directory is held.
func TestRgWalkWorkspaceRootedLinkGitMarkerRevalidatesAlias(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"repo/data": "needle\n", "plain/data": "other\n"},
		map[string]string{"alias": "repo"})
	if err := workspace.root.Mkdir("repo/.git", 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	root, err := newRgWalkWorkspaceLinkRoot(ctx, workspace, rgWalkTestSettings().MaxDirectoryDepth)
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	entry, err := root.entry(ctx, "alias")
	if err != nil {
		t.Fatal(err)
	}
	var hops int
	target, err := root.resolveLink(ctx, entry, &hops)
	if err != nil {
		t.Fatal(err)
	}
	defer target.release()
	held, err := target.directory.openDirectory(ctx, target.entry)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	if !held.gitRoot() {
		t.Fatal("live alias did not report its Git marker")
	}
	if err := workspace.root.Rename("alias", "old-alias"); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.Symlink("plain", "alias"); err != nil {
		t.Fatal(err)
	}
	if held.gitRoot() {
		t.Error("retargeted alias reported its old Git marker")
	}
	repo, err := root.entry(ctx, "repo")
	if err != nil {
		t.Fatal(err)
	}
	direct, err := root.openDirectory(ctx, repo)
	if err != nil {
		t.Fatal(err)
	}
	defer direct.close()
	if !direct.gitRoot() {
		t.Error("the repository's direct route lost its Git marker")
	}
}

// A path component consumed before ".." remains part of the authorized route.
func TestRgWalkWorkspaceRootedLinkRevalidatesTraversedParent(t *testing.T) {
	for _, duringFilter := range []bool{true, false} {
		workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"step/entry": "step\n", "data": "needle\n"},
			map[string]string{"alias": "step/../data"})
		replaceStep := func() {
			if err := workspace.root.Rename("step", "old-step"); err != nil {
				t.Fatal(err)
			}
			if err := workspace.root.WriteFile("step", []byte("no longer a directory\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{"alias"}, rgWalkOptions{
			NoIgnore: true, LinkMode: rgWalkLinksExplicit,
			Filter: func(candidate rgWalkCandidate) bool {
				if duringFilter {
					replaceStep()
				}
				return true
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			if duringFilter {
				t.Errorf("offered %s after replacing the traversed directory", file.DisplayPath)
				return false
			}
			replaceStep()
			if content, err := file.read(16); len(content) != 0 || !errors.Is(err, errRgWalkChanged) {
				t.Errorf("read through replaced directory returned %q, %v", content, err)
			}
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if duringFilter {
			if err != nil || result != (rgWalkResult{}) || len(issues) != 1 || issues[0].Path != "alias" ||
				!errors.Is(issues[0].Err, errRgWalkChanged) {
				t.Errorf("filter replacement: walk %+v, %v, issues %+v", result, err, issues)
			}
		} else if err != nil || result != (rgWalkResult{FileCount: 1}) || len(issues) != 0 {
			t.Errorf("visitor replacement: walk %+v, %v, issues %+v", result, err, issues)
		}
	}
}

// A directory reached before ".." must remain searchable at resolution and throughout the file lease.
// GNU grep and descriptor-relative "." receipt 2394a87e4428818c0137da340b6ef32ff98c9ac3df6380fc34abd202e2c8de4a.
func TestRgWalkWorkspaceRootedLinkRechecksParentSearch(t *testing.T) {
	type cell struct {
		phase   string
		initial fs.FileMode
		mode    fs.FileMode
		err     error
	}
	cases := []cell{
		{phase: "resolve", initial: 0o100, mode: 0o100, err: nil},
		{phase: "filter", initial: 0o700, mode: 0o100, err: nil},
		{phase: "visit", initial: 0o700, mode: 0o100, err: nil},
	}
	if os.Geteuid() != 0 {
		cases = append(cases,
			cell{phase: "resolve", initial: 0o400, mode: 0o400, err: fs.ErrPermission},
			cell{phase: "filter", initial: 0o700, mode: 0o400, err: fs.ErrPermission},
			cell{phase: "visit", initial: 0o700, mode: 0o400, err: fs.ErrPermission},
			cell{phase: "filter", initial: 0o100, mode: 0o400, err: fs.ErrPermission},
			cell{phase: "visit", initial: 0o100, mode: 0o400, err: fs.ErrPermission},
		)
	}
	for _, c := range cases {
		workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"step/entry": "step\n", "data": "needle\n"},
			map[string]string{"alias": "step/../data"})
		t.Cleanup(func() {
			if err := workspace.root.Chmod("step", 0o700); err != nil {
				t.Error(err)
			}
		})
		chmod := func() {
			if err := workspace.root.Chmod("step", c.mode); err != nil {
				t.Fatal(err)
			}
		}
		if err := workspace.root.Chmod("step", c.initial); err != nil {
			t.Fatal(err)
		}
		admissionDenied := c.err != nil && c.phase != "visit"
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{"alias"}, rgWalkOptions{
			NoIgnore: true, LinkMode: rgWalkLinksExplicit,
			Filter: func(candidate rgWalkCandidate) bool {
				if c.phase == "resolve" && admissionDenied {
					t.Errorf("offered candidate %+v after a search permission failure", candidate)
				}
				if c.phase == "filter" {
					chmod()
				}
				return true
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			if admissionDenied {
				t.Errorf("%s: offered %s after search permission was lost", c.phase, file.DisplayPath)
				return false
			}
			if c.phase == "visit" {
				chmod()
			}
			if err := file.probe(); !errors.Is(err, c.err) {
				t.Errorf("%s mode %04o to %04o: probe returned %v, want %v", c.phase, c.initial, c.mode, err, c.err)
			}
			want := "needle\n"
			if c.err != nil {
				want = ""
			}
			if content, err := file.read(16); string(content) != want || !errors.Is(err, c.err) {
				t.Errorf("%s mode %04o to %04o: read returned %q, %v, want %q, %v", c.phase, c.initial, c.mode, content, err, want, c.err)
			}
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if admissionDenied {
			if err != nil || result != (rgWalkResult{}) || len(issues) != 1 || issues[0].Path != "alias" ||
				!errors.Is(issues[0].Err, c.err) {
				t.Errorf("%s mode %04o to %04o: result %+v, %v, issues %+v", c.phase, c.initial, c.mode, result, err, issues)
			}
		} else if err != nil || result != (rgWalkResult{FileCount: 1}) || len(issues) != 0 {
			t.Errorf("%s mode %04o to %04o: result %+v, %v, issues %+v", c.phase, c.initial, c.mode, result, err, issues)
		}
	}
}

// A search-only ancestor can reach a named file, while opening it for listing still requires read access.
// Raw descriptor receipts eda756bc992f694b26da9fbaddb23cf1b9f2d0b4b6e011ee490931422a3a72dc
// and ecbf3b151dbdea039f710fe2a56588dd74ef81acbf41679796a0093a490524b5.
func TestRgWalkWorkspaceSearchOnlyIntermediates(t *testing.T) {
	type cell struct {
		path    string
		options rgWalkOptions
		revoke  string
		issue   error
	}
	strict := rgWalkOptions{NoIgnore: true, LinkMode: rgWalkLinksExplicit}
	probe := rgWalkOptions{NoIgnore: true, FilesOnly: true, ProbeDirectoryOperands: true}
	cases := []cell{
		{path: "step/child/data", options: strict},
		{path: "./alias/child/data", options: strict},
		{path: "step/child/data", options: probe},
	}
	if os.Geteuid() != 0 {
		cases = append(cases,
			cell{path: "step", options: strict, issue: fs.ErrPermission},
			cell{path: "step", options: probe, issue: fs.ErrPermission},
			cell{path: "step/child/data", options: rgWalkOptions{NoIgnore: true}, issue: fs.ErrPermission},
			cell{path: "step/child/data", options: strict, revoke: "filter", issue: fs.ErrPermission},
			cell{path: "step/child/data", options: strict, revoke: "visit"},
		)
	}
	for _, c := range cases {
		workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"step/child/data": "needle\n"},
			map[string]string{"alias": "step"})
		t.Cleanup(func() {
			if err := workspace.root.Chmod("step", 0o700); err != nil {
				t.Error(err)
			}
		})
		if err := workspace.root.Chmod("step", 0o100); err != nil {
			t.Fatal(err)
		}
		revoke := func() {
			if err := workspace.root.Chmod("step", 0o400); err != nil {
				t.Fatal(err)
			}
		}
		options := c.options
		if c.revoke == "filter" {
			options.Filter = func(rgWalkCandidate) bool {
				revoke()
				return true
			}
		}
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{c.path}, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
			if c.issue != nil || file.DisplayPath != c.path || !file.Explicit {
				t.Errorf("%s mode %+v: unexpected file %+v", c.path, c.options, file)
				return false
			}
			var wantError error
			want := "needle\n"
			if c.revoke == "visit" {
				revoke()
				want, wantError = "", fs.ErrPermission
			}
			if err := file.probe(); !errors.Is(err, wantError) {
				t.Errorf("%s: probe returned %v, want %v", c.path, err, wantError)
			}
			if content, err := file.read(16); string(content) != want || !errors.Is(err, wantError) {
				t.Errorf("%s: read returned %q, %v, want %q, %v", c.path, content, err, want, wantError)
			}
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if c.issue != nil {
			if err != nil || result != (rgWalkResult{}) || len(issues) != 1 || issues[0].Path != c.path ||
				!errors.Is(issues[0].Err, c.issue) {
				t.Errorf("%s mode %+v: result %+v, %v, issues %+v, want %v", c.path, c.options, result, err, issues, c.issue)
			}
		} else if err != nil || result != (rgWalkResult{FileCount: 1}) || len(issues) != 0 {
			t.Errorf("%s mode %+v: result %+v, %v, issues %+v", c.path, c.options, result, err, issues)
		}
	}
}

// Bounds link resolution independently of the recursive directory ancestor stack.
// Darwin boundary receipt fc5bb2a32e6bc1a0b01a8a04b8d2787a32bbdbe653954cf611100e8e52144b3a.
func TestRgWalkWorkspaceRootedLinkLimits(t *testing.T) {
	hopLimit := 40
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		hopLimit = 32
	}
	links := map[string]string{"hop1": "data", "deep": "a/b/leaf"}
	for index := 2; index <= hopLimit+1; index++ {
		links[fmt.Sprintf("hop%d", index)] = fmt.Sprintf("hop%d", index-1)
	}
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"data": "needle\n", "a/b/leaf": "deep\n"}, links)
	var files []string
	var issues []rgWalkIssue
	fitted, tooLong := fmt.Sprintf("hop%d", hopLimit), fmt.Sprintf("hop%d", hopLimit+1)
	settings := rgWalkTestSettings()
	settings.MaxDirectoryDepth = 1
	result, err := rgWalkWorkspace(t.Context(), workspace, []string{fitted, tooLong, "deep", "data"},
		rgWalkOptions{NoIgnore: true, LinkMode: rgWalkLinksExplicit}, settings, func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
	if err != nil || result != (rgWalkResult{Stop: rgWalkDepthLimit, FileCount: 1}) ||
		!slices.Equal(files, []string{fitted}) || len(issues) != 1 || issues[0].Path != tooLong || !errors.Is(issues[0].Err, errRgWalkLinkLoop) {
		t.Errorf("link limits: files %q, issues %+v, result %+v, %v", files, issues, result, err)
	}
}

// A skipped alias with an over-depth target leaves the remaining siblings eligible.
func TestRgWalkWorkspaceRootedLinkFiltersBeforeDepthStop(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"walk/z": "later\n", "dir/sub/body": "deep\n"},
		map[string]string{"walk/a-alias": "../dir/sub/body"})
	for _, admit := range []bool{false, true} {
		settings := rgWalkTestSettings()
		settings.MaxDirectoryDepth = 1
		var files []string
		var filtered []string
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{"walk"}, rgWalkOptions{
			NoIgnore: true, LinkMode: rgWalkLinksAll,
			Filter: func(candidate rgWalkCandidate) bool {
				filtered = append(filtered, candidate.Name)
				if candidate.Name == "walk" && (!candidate.Explicit || !candidate.IsDirectory) {
					t.Errorf("explicit root directory metadata %+v", candidate)
				}
				if candidate.Name == "a-alias" {
					if !candidate.UnresolvedLink || candidate.IsDirectory {
						t.Errorf("over-depth alias metadata %+v", candidate)
					}
					return admit
				}
				return true
			},
		}, settings, func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			t.Errorf("unexpected traversal issue %+v", issue)
			return false
		})
		want := rgWalkResult{ListedCount: 2, FileCount: 1}
		wantFiles := []string{"walk/z"}
		wantFiltered := []string{"walk", "a-alias", "z"}
		if admit {
			want = rgWalkResult{ListedCount: 2, Stop: rgWalkDepthLimit}
			wantFiles = nil
			wantFiltered = wantFiltered[:2]
		}
		if err != nil || result != want || !slices.Equal(files, wantFiles) || !slices.Equal(filtered, wantFiltered) {
			t.Errorf("admit %v: filtered %q, files %q, result %+v, %v", admit, filtered, files, result, err)
		}
	}
}

// GNU grep 3.12 distinguishes opening a bare directory from traversing a literal terminal dot.
// Receipt bc8fd79968709d065674f5216de890bf2dc48c3c2784abbb3debd199fdb7d690.
func TestRgWalkWorkspaceTerminalDirectoryProbePermissions(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{
		".rgignore": "{malformed\n", "ordinary/.ignore": "{malformed\n",
	}, map[string]string{
		"read-alias": "read-only", "slash-alias": "read-only/", "dot-alias": "read-only/.",
		"denied-alias": "denied",
	})
	for _, mode := range []struct {
		name string
		perm fs.FileMode
	}{{name: "read-only", perm: 0o400}, {name: "search-only", perm: 0o100}, {name: "denied", perm: 0}} {
		if err := workspace.root.Mkdir(mode.name, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := workspace.root.Chmod(mode.name, 0o700); err != nil {
				t.Error(err)
			}
		})
		if err := workspace.root.Chmod(mode.name, mode.perm); err != nil {
			t.Fatal(err)
		}
	}
	type cell struct {
		path    string
		mode    rgWalkLinkMode
		probe   bool
		exclude bool
		issue   error
	}
	cases := []cell{
		{path: "ordinary", mode: rgWalkLinksNone, probe: true, exclude: false, issue: errRgWalkIsDirectory},
		{path: ".", mode: rgWalkLinksNone, probe: true, exclude: false, issue: errRgWalkIsDirectory},
		{path: "read-only", mode: rgWalkLinksNone, probe: true, exclude: false, issue: errRgWalkIsDirectory},
		{path: "read-only/", mode: rgWalkLinksNone, probe: true, exclude: false, issue: errRgWalkIsDirectory},
		{path: "read-alias", mode: rgWalkLinksExplicit, probe: true, exclude: false, issue: errRgWalkIsDirectory},
		{path: "slash-alias", mode: rgWalkLinksExplicit, probe: true, exclude: false, issue: errRgWalkIsDirectory},
		{path: "read-alias", mode: rgWalkLinksNone, probe: true, exclude: false, issue: errRgWalkIrregular},
		{path: "denied", mode: rgWalkLinksNone, probe: false, exclude: false, issue: errRgWalkIsDirectory},
		{path: "denied", mode: rgWalkLinksNone, probe: true, exclude: true, issue: nil},
	}
	if os.Geteuid() != 0 {
		cases = append(cases,
			cell{path: "read-only/.", mode: rgWalkLinksNone, probe: true, exclude: false, issue: fs.ErrPermission},
			cell{path: "read-only/./", mode: rgWalkLinksNone, probe: true, exclude: false, issue: fs.ErrPermission},
			cell{path: "read-alias/.", mode: rgWalkLinksExplicit, probe: true, exclude: false, issue: fs.ErrPermission},
			cell{path: "dot-alias", mode: rgWalkLinksExplicit, probe: true, exclude: false, issue: fs.ErrPermission},
			cell{path: "search-only", mode: rgWalkLinksNone, probe: true, exclude: false, issue: fs.ErrPermission},
			cell{path: "denied", mode: rgWalkLinksNone, probe: true, exclude: false, issue: fs.ErrPermission},
			cell{path: "denied-alias", mode: rgWalkLinksExplicit, probe: true, exclude: false, issue: fs.ErrPermission},
		)
	}
	for _, c := range cases {
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{c.path}, rgWalkOptions{
			FilesOnly: true, LinkMode: c.mode, ProbeDirectoryOperands: c.probe,
			Filter: func(rgWalkCandidate) bool { return !c.exclude },
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected directory body visitor %s", file.DisplayPath)
			return false
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if err != nil || result != (rgWalkResult{}) {
			t.Errorf("%s: result %+v, %v", c.path, result, err)
		}
		if c.issue == nil {
			if len(issues) != 0 {
				t.Errorf("filtered %s: issues %+v", c.path, issues)
			}
		} else if len(issues) != 1 || issues[0].Path != c.path || !errors.Is(issues[0].Err, c.issue) {
			t.Errorf("%s, links %d, probe %v: issues %+v, want %v", c.path, c.mode, c.probe, issues, c.issue)
		}
	}
}

// Directory open probes recheck the admitted leaf or resolved alias after filtering.
func TestRgWalkWorkspaceTerminalDirectoryProbeRevalidates(t *testing.T) {
	for _, alias := range []bool{false, true} {
		workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{"original/entry": "held\n", "other/entry": "unread\n"},
			map[string]string{"alias": "original"})
		name, mode := "original", rgWalkLinksNone
		if alias {
			name, mode = "alias", rgWalkLinksExplicit
		}
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{name}, rgWalkOptions{
			FilesOnly: true, LinkMode: mode, ProbeDirectoryOperands: true,
			Filter: func(candidate rgWalkCandidate) bool {
				if !candidate.Explicit || !candidate.IsDirectory {
					t.Errorf("directory candidate %+v", candidate)
				}
				if err := workspace.root.Rename(name, "moved"); err != nil {
					t.Fatal(err)
				}
				if alias {
					if err := workspace.root.Symlink("other", name); err != nil {
						t.Fatal(err)
					}
				} else if err := workspace.root.Mkdir(name, 0o700); err != nil {
					t.Fatal(err)
				}
				return true
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected directory body visitor %s", file.DisplayPath)
			return false
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if err != nil || result != (rgWalkResult{}) || len(issues) != 1 || issues[0].Path != name ||
			!errors.Is(issues[0].Err, errRgWalkChanged) {
			t.Errorf("%s replaced: result %+v, %v, issues %+v", name, result, err, issues)
		}
	}
}

// GNU checks excluded explicit directory opens while excluded discovered directories stay silent.
// Receipt 9f346126b8b4c946c95476dd72ee23c990fdd7fb885da51d1440cc5a52834075.
func TestRgWalkWorkspaceExcludedExplicitDirectoryProbes(t *testing.T) {
	workspace := rgWalkWorkspaceLinkFixture(t, map[string]string{
		"denied/body": "unread\n", "readable/.rgignore": "{malformed\n",
		"ancestor/good": "visible\n", "ancestor/denied-child/body": "unread\n",
	}, map[string]string{
		"named-denied": "denied", "moving-alias": "readable", "ancestor/denied-link": "../denied",
	})
	for _, mode := range []struct {
		name string
		perm fs.FileMode
	}{{name: "denied", perm: 0}, {name: "ancestor/denied-child", perm: 0}, {name: "readable", perm: 0o400}} {
		t.Cleanup(func() {
			if err := workspace.root.Chmod(mode.name, 0o700); err != nil {
				t.Error(err)
			}
		})
		if err := workspace.root.Chmod(mode.name, mode.perm); err != nil {
			t.Fatal(err)
		}
	}
	var denied error
	if os.Geteuid() != 0 {
		denied = fs.ErrPermission
	}
	for _, c := range []struct {
		path   string
		probe  bool
		issue  error
		listed int
		file   string
	}{
		{path: "denied", probe: true, issue: denied},
		{path: "named-denied", probe: true, issue: denied},
		{path: "denied"},
		{path: "readable", probe: true},
		{path: "ancestor", probe: true, listed: 3, file: "ancestor/good"},
		{path: "moving-alias", probe: true, issue: errRgWalkChanged},
	} {
		var issues []rgWalkIssue
		var files []string
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{c.path}, rgWalkOptions{
			LinkMode: rgWalkLinksAll, ProbeExcludedDirectoryOperands: c.probe,
			Filter: func(candidate rgWalkCandidate) bool {
				if candidate.Explicit && candidate.Name == "moving-alias" {
					if err := workspace.root.Rename("moving-alias", "old-alias"); err != nil {
						t.Fatal(err)
					}
					if err := workspace.root.Symlink("denied", "moving-alias"); err != nil {
						t.Fatal(err)
					}
				}
				return !candidate.IsDirectory || candidate.Name == "ancestor"
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		var wantFiles []string
		if c.file != "" {
			wantFiles = []string{c.file}
		}
		if err != nil || result != (rgWalkResult{ListedCount: c.listed, FileCount: len(wantFiles)}) || !slices.Equal(files, wantFiles) {
			t.Errorf("%s probe %v: files %q, result %+v, %v", c.path, c.probe, files, result, err)
		}
		if c.issue == nil {
			if len(issues) != 0 {
				t.Errorf("%s probe %v: unexpected issues %+v", c.path, c.probe, issues)
			}
		} else if len(issues) != 1 || issues[0].Path != c.path || !errors.Is(issues[0].Err, c.issue) {
			t.Errorf("%s: issues %+v, want %v", c.path, issues, c.issue)
		}
	}
}

// The exclusion option preserves the ordinary workspace provider for an implicit recursive search.
func TestRgWalkWorkspaceImplicitDiscoveryKeepsDefaultProvider(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"visible": "before\n"})
	result, err := rgWalkWorkspace(t.Context(), workspace, []string{}, rgWalkOptions{
		NoIgnore: true, ProbeExcludedDirectoryOperands: true,
		Filter: func(candidate rgWalkCandidate) bool {
			if candidate.Explicit || candidate.Path != "visible" {
				t.Errorf("unexpected candidate %+v", candidate)
			}
			if err := workspace.root.Rename("visible", "saved"); err != nil {
				t.Fatal(err)
			}
			if err := workspace.root.WriteFile("visible", []byte("after\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return true
		},
	}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		content, err := file.read(16)
		if err != nil || string(content) != "after\n" {
			t.Errorf("ordinary workspace read returned %q, %v", content, err)
		}
		return true
	}, func(issue rgWalkIssue) bool {
		t.Errorf("unexpected traversal issue %+v", issue)
		return false
	})
	if err != nil || result != (rgWalkResult{ListedCount: 1, FileCount: 1}) {
		t.Errorf("implicit walk %+v, %v", result, err)
	}
}
