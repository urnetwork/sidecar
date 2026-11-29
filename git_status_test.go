//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-05's status tests (DESIGN-COMPUTE §13.5's status row): each scenario in testdata/git/status/ is played with
// stock git, and the bundled git's status of the worktree it leaves reads as stock git's in every form (long, -s,
// --porcelain, -sb, --porcelain -b), where the host has git.

package sidecar_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Plays a scenario's steps in dir with stock git: `write <path> <quoted content>`, `remove <path>`, `link <path>
// <target>`, `chmod <path> <octal>` and `git <args>`.
func gitStatusPlay(t *testing.T, dir string, script string) {
	t.Helper()
	for number, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verb, rest, _ := strings.Cut(line, " ")
		full := func(path string) string { return filepath.Join(dir, filepath.FromSlash(path)) }
		switch verb {
		case "write":
			path, quoted, _ := strings.Cut(rest, " ")
			content, err := strconv.Unquote(quoted)
			if err != nil {
				t.Fatalf("line %d: %v", number+1, err)
			}
			if err := os.MkdirAll(filepath.Dir(full(path)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full(path), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		case "remove":
			if err := os.RemoveAll(full(rest)); err != nil {
				t.Fatal(err)
			}
		case "mkdir":
			if err := os.MkdirAll(full(rest), 0o755); err != nil {
				t.Fatal(err)
			}
		case "link":
			path, target, _ := strings.Cut(rest, " ")
			os.Remove(full(path))
			if err := os.Symlink(target, full(path)); err != nil {
				t.Fatal(err)
			}
		case "chmod":
			path, mode, _ := strings.Cut(rest, " ")
			value, err := strconv.ParseUint(mode, 8, 32)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(full(path), os.FileMode(value)); err != nil {
				t.Fatal(err)
			}
		case "git":
			gitStatusStock(t, dir, strings.Fields(rest)...)
		default:
			t.Fatalf("line %d: no step %q", number+1, verb)
		}
	}
}

// Stock git's standard output in dir, dated and named for the corpus.
func gitStatusStock(t *testing.T, dir string, args ...string) string {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, append([]string{"-c", "user.name=corpus", "-c", "user.email=corpus@example.com", "-c", "init.defaultBranch=main"}, args...)...)
	command.Dir = dir
	command.Env = []string{
		"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_DATE=@1767225600 +0000", "GIT_COMMITTER_DATE=@1767225600 +0000",
	}
	out, err := command.Output()
	if err != nil {
		t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

// The status forms each scenario is compared in.
var gitStatusForms = [][]string{{"status"}, {"status", "-s"}, {"status", "--porcelain"}, {"status", "-sb"}, {"status", "--porcelain", "-b"}}

// Every scenario of the corpus: stock git's status, then the bundled git's, of one worktree.
func TestStatusParityCorpus(t *testing.T) {
	scenarios, err := filepath.Glob(filepath.Join("testdata", "git", "status", "*.txt"))
	if err != nil || len(scenarios) < 8 {
		t.Fatalf("the corpus holds %d scenarios, not the 8 it was written with: %v", len(scenarios), err)
	}
	for _, scenario := range scenarios {
		script, err := os.ReadFile(scenario)
		if err != nil {
			t.Fatal(err)
		}
		dir, fileSystem := gitWorldWorktree(t)
		gitStatusStock(t, dir, "init", "-q")
		gitStatusPlay(t, dir, string(script))
		// stock git reads the worktree first: the bundled git's open renders .git/config clean
		wants := []string{}
		for _, form := range gitStatusForms {
			wants = append(wants, gitStatusStock(t, dir, form...))
		}
		for index, form := range gitStatusForms {
			result := sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{FileSystem: fileSystem, Args: form})
			if result.ExitCode != 0 {
				t.Fatalf("%s: git %s answered %d: %s", scenario, strings.Join(form, " "), result.ExitCode, result.Stderr)
			}
			if result.Stdout != wants[index] {
				t.Errorf("%s, git %s:\n--- stock git\n%s--- bundled git\n%s", filepath.Base(scenario), strings.Join(form, " "), wants[index], result.Stdout)
			}
		}
	}
}
