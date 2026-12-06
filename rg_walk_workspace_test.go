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
		{"default", nil, "a\nb\nd/.inside\nd/s/start\nd/t\nd-0\n", false},
		{"dot", []string{"."}, "./a\n./b\n./d/.inside\n./d/s/start\n./d/t\n./d-0\n", false},
		{"dot-slash", []string{"./"}, "./a\n./b\n./d/.inside\n./d/s/start\n./d/t\n./d-0\n", false},
		{"relative-directory", []string{"d"}, "d/.inside\nd/s/start\nd/t\n", false},
		{"explicit-directory", []string{"./d"}, "./d/.inside\n./d/s/start\n./d/t\n", false},
		{"explicit-directory-slash", []string{"./d/"}, "./d/.inside\n./d/s/start\n./d/t\n", false},
		{"double-slash-dot", []string{"d//."}, "d//./.inside\nd//./s/start\nd//./t\n", false},
		{"mixed-paths", []string{"b", "d", "a"}, "b\nd/.inside\nd/s/start\nd/t\na\n", false},
		{"duplicate", []string{"a", "a"}, "a\na\n", false},
		{"explicit-hidden-file", []string{".hidden"}, ".hidden\n", false},
		{"explicit-ignore-dir", []string{"workignore"}, "workignore/x\n", false},
		{"explicit-ignored-file", []string{"d/ignored"}, "d/ignored\n", false},
		{"missing", []string{"missing", "a"}, "a\n", true},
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
		{"d", "d/z:2:hit\n"},
		{"d/z", "2:hit\n"},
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
	for _, link := range []struct{ target, name string }{{".git", "alias"}, {target, "outside"}} {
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
