//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M14-01's grep tests (DESIGN-COMPUTE §13.5's grep row; M14's exit): each case of testdata/git/grep/cases.txt
// searched by stock git's grep and the bundled git's in one worktree answers alike, fixed strings and RE2-compatible
// patterns (stock git's -E), with a worktree change, a binary file and a file with no last end among the tracked files;
// a pattern RE2 refuses answers its error, never a silent miss.

package sidecar_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGrepParity(t *testing.T) {
	cases, err := os.ReadFile(filepath.Join("testdata", "git", "grep", "cases.txt"))
	if err != nil {
		t.Fatal(err)
	}
	porcelain := newGitPorcelain(t)
	porcelain.run("init")
	source := filepath.Join("testdata", "git", "grep", "tree")
	err = filepath.Walk(source, func(name string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		content, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(source, name)
		porcelain.write(filepath.ToSlash(relative), string(content))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	porcelain.run("add", "-A")
	porcelain.run("commit", "-m", "the corpus")
	// a worktree change grep reads, and an untracked file it does not
	porcelain.write("notes.txt", porcelain.read("notes.txt")+"TODO added in the worktree\n")
	porcelain.write("untracked.txt", "TODO untracked\n")
	count := 0
	for _, line := range strings.Split(string(cases), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count += 1
		argv := append([]string{"grep"}, strings.Split(line, "\t")...)
		want, _, exit := gitMergeStock(t, porcelain.dir, 1767225600, argv...)
		result := porcelain.try(argv...)
		if result.Stdout != want || result.ExitCode != exit {
			t.Errorf("git %q:\n--- stock git (%d)\n%s--- bundled git (%d)\n%s%s", argv, exit, want, result.ExitCode, result.Stdout, result.Stderr)
		}
	}
	if count < 16 {
		t.Fatalf("the corpus holds %d cases, not the 16 it was written with", count)
	}
	// RE2 refuses what it does not read, with its error
	refused := porcelain.try("grep", "-E", "(unclosed")
	if refused.ExitCode != 128 || !strings.Contains(refused.Stderr, "fatal: command line, '(unclosed': ") {
		t.Fatalf("a pattern RE2 refuses answered %d: %q", refused.ExitCode, refused.Stderr)
	}
	backreference := porcelain.try("grep", "-E", `(a)\1`)
	if backreference.ExitCode != 128 || !strings.Contains(backreference.Stderr, "invalid escape sequence") {
		t.Fatalf("a backreference RE2 does not take answered %d: %q", backreference.ExitCode, backreference.Stderr)
	}
}
