//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// JJ-8 with real jj (DESIGN-THIRD-PASS.md 52.5), once for every release this host holds: the unmerged-work scan reads
// what jj wrote and lists the changes jj's own log answers, with git beside it and without, from the main workspace and
// from another; a state it does not know is shown as one it can't check. jj runs only to make the repository and to be
// compared with. The shapes jj will not make on demand are thread_jj_test.go's.

package sidecartest_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// The changes jj's log says no remote holds, by id: visible, with content, on no remote's bookmark.
func evsJjOpenChanges(device *evsgit.Device, jjPath string, dir string) []string {
	out := device.MustJj(jjPath, dir, "--ignore-working-copy", "log", "--no-graph", "-r", "(::visible_heads() ~ ::remote_bookmarks() ~ root()) ~ empty()",
		"-T", `change_id ++ "\n"`)
	ids := strings.Fields(out)
	slices.Sort(ids)
	return ids
}

// A scan's change findings by id, and the titles of the rest. A bookmark that is pushed and not in main is a branch not
// merged, as a git repository's is, so it is in neither.
func scanEvsJj(t *testing.T, dir string) (*sidecar.ThreadScanResult, []string, []string) {
	t.Helper()
	result, err := sidecar.ThreadScanRepository(t.Context(), &sidecar.ThreadScanArgs{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	changes, rest := []string{}, []string{}
	for _, finding := range result.Findings {
		if finding.What == sidecar.ThreadWhatChange && finding.Where.Message != "" {
			changes = append(changes, finding.Where.Message)
		} else if finding.What != sidecar.ThreadWhatUnmerged {
			rest = append(rest, finding.Title)
		}
	}
	slices.Sort(changes)
	return result, changes, rest
}

func TestEvsJjOpenWork(t *testing.T) {
	forEachJj(t, func(t *testing.T, jjPath string) {
		for _, layout := range []string{"--colocate", "--no-colocate"} {
			_, _, device := newEvsJjWorld(t)
			parent := t.TempDir()
			dir := filepath.Join(parent, "clone")
			jj := func(args ...string) string {
				return device.MustJj(jjPath, dir, args...)
			}
			device.MustJj(jjPath, parent, "config", "set", "--user", "user.name", "Some One")
			device.MustJj(jjPath, parent, "config", "set", "--user", "user.email", "someone@example.invalid")
			device.MustJj(jjPath, parent, "git", "clone", layout, device.UrRemote(), "clone")
			setupEvsJj(t, device, jjPath, dir, device.JjIdentity())
			if _, err := os.Lstat(filepath.Join(dir, ".git")); os.IsNotExist(err) != (layout == "--no-colocate") {
				t.Fatalf("%s made .git: %v", layout, err)
			}
			if result, changes, rest := scanEvsJj(t, dir); result.Unverified != nil || len(changes)+len(rest) != 0 || result.Repository != dir {
				t.Fatalf("%s: a new clone holds %v %v, unverified %v", layout, changes, rest, result.Unverified)
			}
			// one pushed, one described and amended, one with no description, one empty
			writeEvsJj(t, dir, "plan.md", "plan\n")
			jj("commit", "-m", "write the plan")
			jj("git", "push", "-c", "@-")
			writeEvsJj(t, dir, "parser.txt", "parse\n")
			jj("describe", "-m", "add the parser")
			writeEvsJj(t, dir, "parser.txt", "parse twice\n")
			jj("commit", "-m", "add the parser")
			writeEvsJj(t, dir, "lexer.txt", "lex\n")
			jj("status")
			want := evsJjOpenChanges(device, jjPath, dir)
			result, changes, rest := scanEvsJj(t, dir)
			if len(want) != 2 || result.Unverified != nil || !slices.Equal(changes, want) || len(rest) != 0 {
				t.Fatalf("%s: found %v %v, unverified %v, and jj's log has %v", layout, changes, rest, result.Unverified, want)
			}
			titles := []string{}
			for _, finding := range result.Findings {
				if finding.What == sidecar.ThreadWhatChange {
					titles = append(titles, finding.Title[len("kkkkkkkk"):])
				}
			}
			if !slices.Equal(titles, []string{": no description", ": add the parser"}) {
				t.Errorf("%s: the changes read %q", layout, titles)
			}
			// a second workspace on a change of its own, and a commit of plain git's, whose id jj derives
			second := filepath.Join(parent, "second")
			jj("workspace", "add", "--name", "second", second)
			writeEvsJj(t, second, "notes.txt", "notes\n")
			device.MustJj(jjPath, second, "describe", "-m", "take notes")
			gitDir := filepath.Join(dir, ".git")
			if layout == "--no-colocate" {
				gitDir = filepath.Join(dir, ".jj/repo/store/git")
			}
			main := strings.TrimSpace(jj("log", "--no-graph", "-r", "main@origin", "-T", "commit_id"))
			tree := strings.TrimSpace(device.MustGit(dir, "--git-dir="+gitDir, "rev-parse", strings.TrimSpace(device.MustJj(jjPath, second, "log", "--no-graph", "-r", "@", "-T", "commit_id"))+"^{tree}"))
			plain := strings.TrimSpace(device.MustGit(dir, "--git-dir="+gitDir, "-c", "user.name=agent one", "-c", "user.email="+device.Email(), "commit-tree", tree, "-p", main, "-m", "by git"))
			device.MustGit(dir, "--git-dir="+gitDir, "update-ref", "refs/heads/by-git", plain)
			jj("git", "import")
			want = evsJjOpenChanges(device, jjPath, dir)
			for _, folder := range []string{dir, second} {
				if result, changes, rest := scanEvsJj(t, folder); len(want) != 4 || result.Unverified != nil || result.Repository != dir || !slices.Equal(changes, want) || len(rest) != 0 {
					t.Fatalf("%s, from %s: found %v %v, unverified %v, and jj's log has %v", layout, folder, changes, rest, result.Unverified, want)
				}
			}
			// files no jj command has seen yet
			writeEvsJj(t, dir, "lexer.txt", "lex more\n")
			writeEvsJj(t, second, "more.txt", "more\n")
			if _, _, rest := scanEvsJj(t, dir); !slices.Equal(rest, []string{"workspace default: 1 file jj has not recorded", "workspace second: 1 file jj has not recorded"}) {
				t.Errorf("%s: the files not recorded are %q", layout, rest)
			}
			jj("status")
			device.MustJj(jjPath, second, "status")
			if _, _, rest := scanEvsJj(t, dir); len(rest) != 0 {
				t.Errorf("%s: after jj status, %q", layout, rest)
			}
			// a state of another kind
			writeEvsJj(t, dir, ".jj/repo/op_store/type", "next_op_store")
			if _, _, rest := scanEvsJj(t, dir); !slices.Contains(rest, "clone: a jj repository this version can't check") {
				t.Errorf("%s: a state it does not know reads %q", layout, rest)
			}
		}
	})
}
