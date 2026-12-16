//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The real workspace supplies directory entries and bounded file bodies to the rg walk.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Creates a rooted workspace and populates its synthetic files with the normal write path.
func rgWalkWorkspaceFixture(t *testing.T, files map[string]string) *harnessWorkspace {
	t.Helper()
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), CapByteCount: 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := workspace.Remove(); err != nil {
			t.Error(err)
		}
	})
	for name, contents := range files {
		if dir := path.Dir(name); dir != "." {
			if err := workspace.root.MkdirAll(filepath.FromSlash(dir), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := workspace.WriteFile(name, []byte(contents)); err != nil {
			t.Fatal(err)
		}
	}
	return workspace
}

// Reused ancestor rules keep their original byte charge and remain scoped to one walk.
func TestRgWalkWorkspaceParentIgnoreCacheBudget(t *testing.T) {
	const root = "{root\nomit-root.txt\n"
	const parent = "{parent\nomit-parent.txt\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore": root, "a/.rgignore": parent,
		"a/one/keep.txt": "needle\n", "a/one/omit-root.txt": "excluded\n",
		"a/two/keep.txt": "needle\n", "a/two/omit-parent.txt": "excluded\n",
	})
	settings := rgWalkTestSettings()
	settings.MaxIgnoreByteCount = int64(len(root) + len(parent))
	for _, cell := range []struct {
		name  string
		cache bool
		files []string
		stop  rgWalkStop
	}{
		{name: "first invocation", cache: true, files: []string{"a/one/keep.txt", "./a/two/keep.txt"}},
		{name: "fresh invocation", cache: true, files: []string{"a/one/keep.txt", "./a/two/keep.txt"}},
		{name: "ordinary walk", files: []string{"a/one/keep.txt"}, stop: rgWalkIgnoreByteLimit},
	} {
		var files []string
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, []string{"a/one", "./a/two"},
			rgWalkOptions{WorkspaceParentIgnores: cell.cache}, settings,
			func(file rgWalkFile) bool {
				files = append(files, file.DisplayPath)
				return true
			}, func(issue rgWalkIssue) bool {
				issues = append(issues, issue)
				return true
			})
		if err != nil || result.Stop != cell.stop || result.IgnoreByteCount != settings.MaxIgnoreByteCount || !slices.Equal(files, cell.files) {
			t.Errorf("%s walked %+v, %v, files %q, want stop %v and files %q", cell.name, result, err, files, cell.stop, cell.files)
		}
		if len(issues) != 2 || issues[0].Ignore == nil || issues[1].Ignore == nil || issues[0].IgnoreContinuation ||
			issues[0].IgnoreParent != cell.cache || issues[1].IgnoreParent != cell.cache || issues[1].IgnoreContinuation != cell.cache {
			t.Fatalf("%s reported unexpected ancestor boundaries %+v", cell.name, issues)
		}
	}
}

// Reopening the same logical parent after replacement must load its newly authorized rules.
func TestRgWalkWorkspaceParentIgnoreCacheReplacedDirectory(t *testing.T) {
	// Darwin and Linux can rename an open directory used by the retained ancestor chain.
	if !rgWalkWorkspaceLinksSupported {
		return
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a/.rgignore": "old-only.txt\n", "a/one/keep.txt": "first\n",
		"replacement/.rgignore": "new-only.txt\n", "replacement/two/old-only.txt": "visible\n", "replacement/two/new-only.txt": "hidden\n",
	})
	var paths []string
	result, err := rgWalkWorkspace(t.Context(), workspace, []string{"a/one", "a/two"},
		rgWalkOptions{WorkspaceParentIgnores: true}, rgWalkTestSettings(),
		func(file rgWalkFile) bool {
			paths = append(paths, file.Path)
			if file.Path == "a/one/keep.txt" {
				if err := workspace.root.Rename("a", "previous"); err != nil {
					t.Fatal(err)
				}
				if err := workspace.root.Rename("replacement", "a"); err != nil {
					t.Fatal(err)
				}
			}
			return true
		}, func(issue rgWalkIssue) bool {
			t.Errorf("unexpected issue %+v", issue)
			return false
		})
	if want := []string{"a/one/keep.txt", "a/two/old-only.txt"}; err != nil || result.Stop != rgWalkComplete ||
		result.IgnoreByteCount != int64(len("old-only.txt\n")+len("new-only.txt\n")) || !slices.Equal(paths, want) {
		t.Errorf("walk after replacement returned %+v, %v, paths %q, want %q", result, err, paths, want)
	}
}

// Refuses a terminal directory that the workspace cannot open before loading its ancestor rules.
func TestRgWalkWorkspaceParentIgnoreCacheDropsUnheldDirectory(t *testing.T) {
	if !rgWalkWorkspaceLinksSupported || os.Geteuid() == 0 {
		return
	}
	const rule = "{parent\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a/.rgignore": rule, "a/visible/body": "needle\n", "a/denied/body": "unreadable\n",
	})
	if err := workspace.root.Chmod("a/denied", 0); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := workspace.root.Chmod("a/denied", 0o700); err != nil {
			t.Error(err)
		}
	}()
	for _, cell := range []struct {
		paths  []string
		files  int
		issues int
	}{
		{paths: []string{"a/denied"}, issues: 1},
		{paths: []string{"a/visible", "a/denied", "a/visible"}, files: 2, issues: 3},
	} {
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, cell.paths,
			rgWalkOptions{WorkspaceParentIgnores: true}, rgWalkTestSettings(),
			func(file rgWalkFile) bool {
				if file.Path != "a/visible/body" {
					t.Errorf("walk offered an unexpected path %q", file.Path)
				}
				return true
			}, func(issue rgWalkIssue) bool {
				issues = append(issues, issue)
				return true
			})
		if err != nil || result.Stop != rgWalkComplete || result.FileCount != cell.files ||
			result.IgnoreByteCount != int64(cell.files*len(rule)) || len(issues) != cell.issues {
			t.Fatalf("walk %q returned %+v, %v, issues %+v", cell.paths, result, err, issues)
		}
		denied := issues[len(issues)/2]
		if denied.Path != "a/denied" || !errors.Is(denied.Err, fs.ErrPermission) || denied.Ignore != nil {
			t.Fatalf("missing ordinary permission refusal for %q: %+v", cell.paths, denied)
		}
		if cell.files > 0 && (!issues[0].IgnoreParent || issues[0].IgnoreContinuation || !issues[2].IgnoreParent || issues[2].IgnoreContinuation) {
			t.Errorf("the denied operand reused an ancestor report: %+v", issues)
		}
	}
}

// Control files outside the authorized workspace have no effect on its listing or status.
func TestHarnessRgWorkspaceParentIgnoreConfinesLookup(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a/l1/keep.txt": "needle one\n", "a/l1/outer-suppressed.txt": "needle outside\n",
	})
	parentIgnore := filepath.Join(filepath.Dir(workspace.HostPath()), ".rgignore")
	if err := os.WriteFile(parentIgnore, []byte("{outside\nouter-suppressed.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := harnessRgTestAgent(t, workspace, nil)
	const want = "a/l1/keep.txt\na/l1/outer-suppressed.txt\n"
	for _, argv := range [][]string{{"--files"}, {"--files", "a/l1"}} {
		result := harnessRgTestCall(t, agent, argv...)
		if result.text != want {
			t.Errorf("rg %q returned %q, want %q", argv, result.text, want)
		}
		harnessRgTestStatus(t, result, 0, "")
	}
}

// The reference preserves explicit spelling and operand order while sorting each directory separately.
// Receipt SHA-256: baf84f3e906461bca83866084fb7d70852db7b3ecfe56e6056c22091478e6877.
func TestRgWalkWorkspaceReferencePaths(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"a": "hit\n", "b": "hit\n", ".hidden": "hit\n", "d/.inside": "hit\n", "d/t": "hit\n",
		"d/ignored": "hit\n", "d/s/start": "hit\n", "d-0": "hit\n", "d/.rgignore": "!/.inside\n",
		"workignore/x": "hit\n", ".rgignore": "d/ignored\nworkignore/\n",
	})
	for _, c := range []struct {
		name    string
		paths   []string
		visible string
		missing bool
	}{
		{name: "default", paths: nil, visible: "a\nb\nd/.inside\nd/s/start\nd/t\nd-0\n", missing: false},
		{name: "dot", paths: []string{"."}, visible: "./a\n./b\n./d/.inside\n./d/s/start\n./d/t\n./d-0\n", missing: false},
		{name: "dot-slash", paths: []string{"./"}, visible: "./a\n./b\n./d/.inside\n./d/s/start\n./d/t\n./d-0\n", missing: false},
		{name: "relative-directory", paths: []string{"d"}, visible: "d/.inside\nd/s/start\nd/t\n", missing: false},
		{name: "explicit-directory", paths: []string{"./d"}, visible: "./d/.inside\n./d/s/start\n./d/t\n", missing: false},
		{name: "explicit-directory-slash", paths: []string{"./d/"}, visible: "./d/.inside\n./d/s/start\n./d/t\n", missing: false},
		{name: "double-slash-dot", paths: []string{"d//."}, visible: "d//./.inside\nd//./s/start\nd//./t\n", missing: false},
		{name: "mixed-paths", paths: []string{"b", "d", "a"}, visible: "b\nd/.inside\nd/s/start\nd/t\na\n", missing: false},
		{name: "duplicate", paths: []string{"a", "a"}, visible: "a\na\n", missing: false},
		{name: "explicit-hidden-file", paths: []string{".hidden"}, visible: ".hidden\n", missing: false},
		{name: "explicit-ignore-dir", paths: []string{"workignore"}, visible: "workignore/x\n", missing: false},
		{name: "explicit-ignored-file", paths: []string{"d/ignored"}, visible: "d/ignored\n", missing: false},
		{name: "missing", paths: []string{"missing", "a"}, visible: "a\n", missing: true},
	} {
		var visible strings.Builder
		var issues []rgWalkIssue
		result, err := rgWalkWorkspace(t.Context(), workspace, c.paths, rgWalkOptions{}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			visible.WriteString(file.DisplayPath)
			visible.WriteByte('\n')
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		if err != nil || result.Stop != rgWalkComplete || visible.String() != c.visible {
			t.Errorf("%s visible %q, want %q, result %+v, %v", c.name, visible.String(), c.visible, result, err)
		}
		if c.missing {
			if len(issues) != 1 || issues[0].Path != "missing" || !errors.Is(issues[0].Err, fs.ErrNotExist) {
				t.Errorf("%s issues: %v", c.name, issues)
			}
		} else if len(issues) != 0 {
			t.Errorf("%s issues: %v", c.name, issues)
		}
	}
}

// Delivers authorized relative names and preserves spelling through the native filter and file visit.
func TestRgWalkWorkspaceFilterKeepsOperandAuthority(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore": "{malformed\n", "dir/.ignore": "{malformed\n",
		"dir/ok.txt": "body\n", "dir/deny.txt": "unread\n",
	})
	var candidates []rgWalkCandidate
	var issues []rgWalkIssue
	var escaped func(int64) ([]byte, error)
	options := rgWalkOptions{FilesOnly: true, Filter: func(candidate rgWalkCandidate) bool {
		candidates = append(candidates, candidate)
		return candidate.Name != "deny.txt"
	}}
	paths := []string{"./dir/", "./dir//ok.txt", "dir/deny.txt", "../outside", ".git/secret"}
	result, err := rgWalkWorkspace(t.Context(), workspace, paths, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
		if file.Path != "dir/ok.txt" || file.DisplayPath != "./dir//ok.txt" || !file.PrefixPath || !file.Explicit {
			t.Errorf("file metadata %+v", file)
		}
		if content, err := file.read(16); err != nil || string(content) != "body\n" {
			t.Errorf("read %q, %v", content, err)
		}
		escaped = file.read
		return true
	}, func(issue rgWalkIssue) bool {
		issues = append(issues, issue)
		return true
	})
	if want := []rgWalkCandidate{
		{Path: "dir", DisplayPath: "./dir/", Name: "dir", Explicit: true, IsDirectory: true},
		{Path: "dir/ok.txt", DisplayPath: "./dir//ok.txt", Name: "ok.txt", Explicit: true},
		{Path: "dir/deny.txt", DisplayPath: "dir/deny.txt", Name: "deny.txt", Explicit: true},
	}; !slices.Equal(candidates, want) {
		t.Errorf("candidates %+v, want %+v", candidates, want)
	}
	if len(issues) != 3 || issues[0].Path != "./dir/" || !errors.Is(issues[0].Err, errRgWalkIsDirectory) {
		t.Fatalf("issues %v", issues)
	}
	for _, issue := range issues[1:] {
		if issue.Path != "" || !errors.Is(issue.Err, ErrHarnessWorkspacePath) {
			t.Errorf("refused path issue %v", issue)
		}
	}
	if err != nil || result != (rgWalkResult{FileCount: 1}) || escaped == nil {
		t.Fatalf("result %+v, %v, escaped reader present %v", result, err, escaped != nil)
	}
	if content, err := escaped(16); len(content) != 0 || !errors.Is(err, errRgWalkFileReadClosed) {
		t.Errorf("escaped read %q, %v", content, err)
	}
}

// Revoking workspace authority during a metadata filter prevents file delivery and later candidates.
func TestRgWalkWorkspaceFilterHonorsRevocation(t *testing.T) {
	for _, admit := range []bool{false, true} {
		workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": "first\n", "b": "second\n"})
		var names []string
		options := rgWalkOptions{NoIgnore: true, Filter: func(candidate rgWalkCandidate) bool {
			names = append(names, candidate.Path)
			if err := workspace.Remove(); err != nil {
				t.Error(err)
			}
			return admit
		}}
		result, err := rgWalkWorkspace(t.Context(), workspace, nil, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected file %s after revocation", file.Path)
			return false
		}, nil)
		if !errors.Is(err, ErrHarnessWorkspaceRemoved) || result != (rgWalkResult{ListedCount: 2}) ||
			!slices.Equal(names, []string{"a"}) {
			t.Errorf("admit %v, candidates %q, result %+v, %v", admit, names, result, err)
		}
	}
}

// The authorized listing and file reader compose with the compiled matcher and the pipe line renderer.
func TestRgWalkWorkspaceComposesMatcherAndLineOutput(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"d/.gitignore": "omit\n", "d/omit": "hit\n", "d/z": "miss\nhit\n",
	})
	if err := workspace.root.Mkdir("d/.git", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path   string
		output string
	}{
		{path: "d", output: "d/z:2:hit\n"},
		{path: "d/z", output: "2:hit\n"},
	} {
		args, display, err := rgParseArgs([]string{"-n", "hit", c.path}, defaultRgArgsSettings())
		if err != nil || display != rgArgsDisplayNone || args == nil {
			t.Fatalf("arguments: %+v, %v, %v", args, display, err)
		}
		compiled, err := rgCompilePatterns(t.Context(), args, defaultRgPatternSettings())
		if err != nil {
			t.Fatal(err)
		}
		var stdout []byte
		result, err := rgWalkWorkspace(t.Context(), workspace, args.Paths, rgWalkOptions{Hidden: args.Hidden, NoIgnore: args.NoIgnore},
			rgWalkTestSettings(), func(file rgWalkFile) bool {
				content, err := file.read(int64(len("miss\nhit\n")))
				if err != nil {
					t.Errorf("%s read: %v", file.DisplayPath, err)
					return false
				}
				if short, err := file.read(int64(len(content)) - 1); !errors.Is(err, errRgWalkReadLimit) || len(short) != 0 {
					t.Errorf("short read of %s: %q, %v", file.DisplayPath, short, err)
				}
				_, err = rgPrintLines(t.Context(), args, compiled, content, rgPrintLineOptions{Path: file.DisplayPath, PrefixPath: file.PrefixPath},
					func(record rgPrintLineRecord) rgPrintLineDecision {
						stdout = record.appendTo(stdout)
						return rgPrintLineAccept
					})
				if err != nil {
					t.Error(err)
				}
				return err == nil
			}, func(issue rgWalkIssue) bool {
				t.Errorf("unexpected issue %v", issue)
				return false
			})
		if err != nil || result.Stop != rgWalkComplete || result.FileCount != 1 || string(stdout) != c.output {
			t.Errorf("%s stdout %q, want %q, result %+v, %v", c.path, stdout, c.output, result, err)
		}
	}
}

// Walked and explicit links cannot disclose workspace metadata or files outside the root.
func TestRgWalkWorkspaceProtectedPathsAndLinks(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"safe": "visible\n"})
	if err := workspace.root.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.WriteFile(".git/secret", []byte("hidden\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, link := range []struct{ target, name string }{{target: ".git", name: "alias"}, {target: target, name: "outside"}} {
		if err := workspace.root.Symlink(link.target, link.name); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			t.Fatal(err)
		}
	}
	var files []string
	var issues []rgWalkIssue
	result, err := rgWalkWorkspace(t.Context(), workspace, []string{".", "alias/secret", "outside", ".git/secret", "../outside"},
		rgWalkOptions{Hidden: true, NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			files = append(files, file.Path)
			if err := workspace.root.Rename("safe", "moved"); err != nil {
				t.Fatal(err)
			}
			if err := workspace.root.Symlink(target, "safe"); err != nil {
				t.Fatal(err)
			}
			if content, err := file.read(128); !errors.Is(err, errRgWalkIrregular) || len(content) != 0 {
				t.Errorf("replaced path read %q, %v", content, err)
			}
			if err := file.probe(); !errors.Is(err, errRgWalkIrregular) {
				t.Errorf("replaced path probe returned %v", err)
			}
			return true
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
	if err != nil || result.Stop != rgWalkComplete || !slices.Equal(files, []string{"safe"}) || len(issues) != 4 {
		t.Fatalf("paths %q, issues %v, result %+v, %v", files, issues, result, err)
	}
	for _, issue := range issues[:2] {
		if !errors.Is(issue.Err, errRgWalkIrregular) {
			t.Errorf("link issue %v", issue)
		}
	}
	for _, issue := range issues[2:] {
		if issue.Path != "" || !errors.Is(issue.Err, ErrHarnessWorkspacePath) {
			t.Errorf("refused path issue %v", issue)
		}
	}
}

// A native probe needs open permission, is independent of body size and dies with the workspace lease.
// GNU grep 3.12 host receipt 9d705741eaa380a7535b2930252be2588a23349c1109a179b03cbaa4134181be.
func TestRgWalkWorkspaceProbeIsSizeNeutralAndRevocable(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"data": "nonempty\n", "denied": "unreadable\n", "revoke": "revoked\n", "later": "unvisited\n",
	})
	paths := []string{"data"}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := workspace.root.Chmod("denied", 0); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, "denied")
	}
	paths = append(paths, "revoke", "later")
	var earlier func() error
	result, err := rgWalkWorkspace(t.Context(), workspace, paths, rgWalkOptions{NoIgnore: true},
		rgWalkTestSettings(), func(file rgWalkFile) bool {
			switch file.Path {
			case "data":
				if content, err := file.read(0); len(content) != 0 || !errors.Is(err, errRgWalkReadLimit) {
					t.Errorf("zero-byte read returned %q, %v", content, err)
				}
				if err := file.probe(); err != nil {
					t.Errorf("nonempty file probe returned %v", err)
				}
				earlier = file.probe
			case "denied":
				if err := file.probe(); !errors.Is(err, fs.ErrPermission) {
					t.Errorf("denied file probe returned %v", err)
				}
			case "revoke":
				if err := workspace.Remove(); err != nil {
					t.Fatal(err)
				}
				if err := file.probe(); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
					t.Errorf("revoked file probe returned %v", err)
				}
			default:
				t.Errorf("offered %s after workspace removal", file.Path)
			}
			return true
		}, nil)
	if !errors.Is(err, ErrHarnessWorkspaceRemoved) || result != (rgWalkResult{FileCount: len(paths) - 1}) || earlier == nil {
		t.Fatalf("walk result %+v, %v", result, err)
	}
	if err := earlier(); !errors.Is(err, errRgWalkFileReadClosed) {
		t.Errorf("earlier probe returned %v", err)
	}
}

// A root-level body reader expires even when the workspace and search context are both still live.
func TestRgWalkWorkspaceReadExpiresAfterEarlyStop(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"visible": "body\n"})
	var escaped func(int64) ([]byte, error)
	ctx := t.Context()
	result, err := rgWalkWorkspace(ctx, workspace, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		escaped = file.read
		return false
	}, nil)
	if err != nil || result.Stop != rgWalkVisitorStopped || result.FileCount != 1 || escaped == nil || ctx.Err() != nil || workspace.usable() != nil {
		t.Fatalf("walk result %+v, %v", result, err)
	}
	if content, err := escaped(16); len(content) != 0 || !errors.Is(err, errRgWalkFileReadClosed) {
		t.Errorf("escaped workspace reader returned %q, %v", content, err)
	}
}

// Metadata-only traversal reports workspace removal even with unvisited names buffered after the first callback.
func TestRgWalkWorkspaceRemovalStopsFileListing(t *testing.T) {
	args, display, err := rgParseArgs([]string{"--files"}, defaultRgArgsSettings())
	if err != nil || display != rgArgsDisplayNone || args == nil || args.Mode != rgArgsModeFiles {
		t.Fatalf("arguments: %+v, %v, %v", args, display, err)
	}
	for _, keepGoing := range []bool{true, false} {
		workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": "first\n", "b": "second\n"})
		var names []string
		result, err := rgWalkWorkspace(t.Context(), workspace, args.Paths, rgWalkOptions{Hidden: args.Hidden, NoIgnore: args.NoIgnore},
			rgWalkTestSettings(), func(file rgWalkFile) bool {
				names = append(names, file.Path)
				if err := workspace.Remove(); err != nil {
					t.Error(err)
				}
				return keepGoing
			}, func(issue rgWalkIssue) bool {
				t.Errorf("unexpected issue %v", issue)
				return false
			})
		if !errors.Is(err, ErrHarnessWorkspaceRemoved) || result.FileCount != 1 || !slices.Equal(names, []string{"a"}) {
			t.Errorf("keepGoing=%v, names %q, result %+v, %v", keepGoing, names, result, err)
		}
	}
}

// Removes the real workspace after its provider reads the body, before the visitor can receive the bytes.
type rgWalkWorkspaceRemovedReader struct {
	*rgWalkWorkspaceDirectory
	readBytes []byte
}

// Delivers the condition from a body read that lost its workspace authority in flight.
func (self *rgWalkWorkspaceRemovedReader) readFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	content, err := self.rgWalkWorkspaceDirectory.readFile(ctx, name, limit)
	if err != nil {
		return nil, err
	}
	self.readBytes = content
	if err := self.workspace.Remove(); err != nil {
		return nil, err
	}
	return content, ErrHarnessWorkspaceRemoved
}

// Workspace removal withholds bytes already read while the active visitor and search context remain live.
func TestRgWalkWorkspaceRemovalWithholdsBody(t *testing.T) {
	const body = "body\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"visible": body})
	root := &rgWalkWorkspaceRemovedReader{rgWalkWorkspaceDirectory: &rgWalkWorkspaceDirectory{workspace: workspace, root: workspace.root}}
	ctx := t.Context()
	result, err := rgWalk(ctx, root, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		content, err := file.read(16)
		if len(content) != 0 || !errors.Is(err, ErrHarnessWorkspaceRemoved) {
			t.Errorf("revoked read returned %q, %v", content, err)
		}
		return true
	}, nil)
	if !errors.Is(err, ErrHarnessWorkspaceRemoved) || result.FileCount != 1 || ctx.Err() != nil || string(root.readBytes) != body {
		t.Errorf("revoked walk result %+v, %v, context %v, acquired %q", result, err, ctx.Err(), root.readBytes)
	}
}
