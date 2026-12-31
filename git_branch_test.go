//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-05's branch, switch, checkout and restore tests (DESIGN-COMPUTE §13.5's rows): round trips between branches
// carry local changes to paths the branches hold alike and refuse to overwrite others, restore and checkout -- give
// the index's files back, restore --staged unstages, and branch -d refuses an unmerged branch; stock git's status
// agrees with the worktree each leaves.

package sidecar_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Reads a worktree file.
func (self *gitPorcelain) read(path string) string {
	self.t.Helper()
	content, err := os.ReadFile(filepath.Join(self.dir, filepath.FromSlash(path)))
	if err != nil {
		return "<missing>"
	}
	return string(content)
}

func TestCheckoutRestoreSwitch(t *testing.T) {
	porcelain := newGitPorcelain(t)
	porcelain.run("init")
	porcelain.write("a.txt", "a on main\n")
	porcelain.write("keep.txt", "kept\n")
	porcelain.run("add", "-A")
	porcelain.run("commit", "-m", "first")
	porcelain.run("branch", "side")
	porcelain.write("a.txt", "a, second on main\n")
	porcelain.write("main-only.txt", "only main\n")
	porcelain.run("add", "-A")
	porcelain.run("commit", "-m", "second")

	// a local change to a path the branches hold differently refuses the switch, naming it
	porcelain.write("a.txt", "a local change\n")
	refused := porcelain.try("switch", "side")
	if refused.ExitCode != 1 || !strings.Contains(refused.Stderr, "Your local changes to the following files would be overwritten by checkout:\n\ta.txt\n") {
		t.Fatalf("a switch over a local change: %d %q", refused.ExitCode, refused.Stderr)
	}
	// one of the two alone, and nothing is changed by both
	if both := porcelain.try("restore", "--staged", "--worktree", "a.txt"); both.ExitCode != 129 || !strings.Contains(both.Stderr, "--staged") || porcelain.read("a.txt") != "a local change\n" {
		t.Fatalf("a restore of the index and the file: %d %q, a %q", both.ExitCode, both.Stderr, porcelain.read("a.txt"))
	}
	// restore gives the index's file back; a change to a path held alike is carried
	porcelain.run("restore", "a.txt")
	if porcelain.read("a.txt") != "a, second on main\n" {
		t.Fatalf("restore left %q", porcelain.read("a.txt"))
	}
	porcelain.write("keep.txt", "kept, changed locally\n")
	switched := porcelain.run("switch", "side")
	if switched.Stderr != "Switched to branch 'side'\n" || switched.Stdout != "M\tkeep.txt\n" {
		t.Fatalf("the switch printed %q %q", switched.Stdout, switched.Stderr)
	}
	if porcelain.read("a.txt") != "a on main\n" || porcelain.read("main-only.txt") != "<missing>" || porcelain.read("keep.txt") != "kept, changed locally\n" {
		t.Fatalf("on side: a %q, main-only %q, keep %q", porcelain.read("a.txt"), porcelain.read("main-only.txt"), porcelain.read("keep.txt"))
	}
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != " M keep.txt\n" {
		t.Fatalf("stock git's status on side: %q", status)
	}
	if already := porcelain.run("switch", "side"); already.Stderr != "Already on 'side'\n" {
		t.Fatalf("a switch to the branch HEAD is on: %q", already.Stderr)
	}
	// checkout <branch> goes back; checkout -- <path> restores the index's file
	porcelain.run("checkout", "main")
	if porcelain.read("a.txt") != "a, second on main\n" || porcelain.read("main-only.txt") != "only main\n" {
		t.Fatalf("back on main: a %q, main-only %q", porcelain.read("a.txt"), porcelain.read("main-only.txt"))
	}
	porcelain.run("checkout", "--", "keep.txt")
	if porcelain.read("keep.txt") != "kept\n" {
		t.Fatalf("checkout -- left %q", porcelain.read("keep.txt"))
	}
	// checkout <path> with no -- is a path where no branch takes the name, and says what it wrote back as git does;
	// a name that is neither is refused as git refuses it, and a commit, which ur git does not detach to, is named
	porcelain.write("keep.txt", "kept, changed again\n")
	if bare := porcelain.run("checkout", "keep.txt"); bare.Stderr != "Updated 1 path from the index\n" || porcelain.read("keep.txt") != "kept\n" {
		t.Fatalf("checkout of a bare path: %q, the file %q", bare.Stderr, porcelain.read("keep.txt"))
	}
	if clean := porcelain.run("checkout", "."); clean.Stderr != "Updated 0 paths from the index\n" {
		t.Fatalf("checkout . of a clean worktree: %q", clean.Stderr)
	}
	if neither := porcelain.try("checkout", "nope"); neither.ExitCode != 1 || neither.Stderr != "error: pathspec 'nope' did not match any file(s) known to git\n" {
		t.Fatalf("checkout of neither a branch nor a path: %d %q", neither.ExitCode, neither.Stderr)
	}
	if detached := porcelain.try("checkout", "HEAD~1"); detached.ExitCode != 128 || !strings.Contains(detached.Stderr, "switch -c <branch> HEAD~1") {
		t.Fatalf("checkout of a commit: %d %q", detached.ExitCode, detached.Stderr)
	}
	// switch -c makes a branch at HEAD; restore --staged unstages
	created := porcelain.run("switch", "-c", "feature")
	if created.Stderr != "Switched to a new branch 'feature'\n" {
		t.Fatalf("switch -c printed %q", created.Stderr)
	}
	// checkout -b is the same, from the start that it names
	if again := porcelain.run("checkout", "-b", "earlier", "HEAD~1"); again.Stderr != "Switched to a new branch 'earlier'\n" || porcelain.read("a.txt") != "a on main\n" {
		t.Fatalf("checkout -b printed %q, a.txt holds %q", again.Stderr, porcelain.read("a.txt"))
	}
	if taken := porcelain.try("checkout", "-b", "feature"); taken.ExitCode != 128 || taken.Stderr != "fatal: a branch named 'feature' already exists\n" {
		t.Fatalf("checkout -b of a branch that there is: %d %q", taken.ExitCode, taken.Stderr)
	}
	// with -q a command prints nothing but its warnings and why it failed
	if quiet := porcelain.quiet("switch", "feature"); quiet.ExitCode != 0 || quiet.Stdout+quiet.Stderr != "" || porcelain.read("a.txt") != "a, second on main\n" {
		t.Fatalf("switch -q: %d %q%q", quiet.ExitCode, quiet.Stdout, quiet.Stderr)
	}
	porcelain.run("branch", "-D", "earlier")
	if warned := porcelain.quiet("reset", "--hard"); warned.ExitCode != 0 || warned.Stdout != "" || warned.Stderr != sidecar.GitResetHardWarning+"\n" {
		t.Fatalf("reset -q --hard: %d %q%q", warned.ExitCode, warned.Stdout, warned.Stderr)
	}
	if failed := porcelain.quiet("switch", "none"); failed.ExitCode != 128 || failed.Stderr != "fatal: invalid reference: none\n" {
		t.Fatalf("switch -q to no branch: %d %q", failed.ExitCode, failed.Stderr)
	}
	porcelain.write("a.txt", "staged on feature\n")
	porcelain.run("add", "a.txt")
	porcelain.run("restore", "--staged", "a.txt")
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != " M a.txt\n" {
		t.Fatalf("stock git's status after restore --staged: %q", status)
	}
	if missing := porcelain.try("restore", "nope.txt"); missing.ExitCode != 1 || missing.Stderr != "error: pathspec 'nope.txt' did not match any file(s) known to git\n" {
		t.Fatalf("restore of no path: %d %q", missing.ExitCode, missing.Stderr)
	}
	// branch lists, refuses to delete an unmerged branch without -D, deletes a merged one
	porcelain.run("restore", "a.txt")
	listed := porcelain.run("branch")
	if listed.Stdout != "* feature\n  main\n  side\n" {
		t.Fatalf("branch lists %q", listed.Stdout)
	}
	porcelain.run("switch", "side")
	porcelain.write("side.txt", "side's own\n")
	porcelain.run("add", "side.txt")
	porcelain.run("commit", "-m", "on side")
	porcelain.run("switch", "main")
	if unmerged := porcelain.try("branch", "-d", "side"); unmerged.ExitCode != 1 || !strings.Contains(unmerged.Stderr, "error: the branch 'side' is not fully merged") {
		t.Fatalf("branch -d of an unmerged branch: %d %q", unmerged.ExitCode, unmerged.Stderr)
	}
	if deleted := porcelain.run("branch", "-d", "feature"); !strings.HasPrefix(deleted.Stdout, "Deleted branch feature (was ") {
		t.Fatalf("branch -d printed %q", deleted.Stdout)
	}
	if forced := porcelain.run("branch", "-D", "side"); !strings.HasPrefix(forced.Stdout, "Deleted branch side (was ") {
		t.Fatalf("branch -D printed %q", forced.Stdout)
	}
	gitStock(t, porcelain.dir, "fsck", "--strict", "--no-dangling")
}

// The two-way switch's keep and refuse rules: each case played twice by stock git, then switched once by stock git
// and once by the bundled git, with the same exit status, the same text on each stream, and the same index and files
// after, as stock git's status and the files read them.
func TestSwitchTwoWayParity(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	stock := func(dir string, args ...string) (string, string, int) {
		command := exec.Command(gitPath, append([]string{"-c", "user.name=corpus", "-c", "user.email=corpus@example.com"}, args...)...)
		command.Dir = dir
		command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		command.Stdout, command.Stderr = stdout, stderr
		exitCode := 0
		if err := command.Run(); err != nil {
			exited := (*exec.ExitError)(nil)
			if !errors.As(err, &exited) {
				t.Fatal(err)
			}
			exitCode = exited.ExitCode()
		}
		return stdout.String(), stderr.String(), exitCode
	}
	files := func(dir string) map[string]string {
		held := map[string]string{}
		err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() && entry.Name() == ".git" {
				return filepath.SkipDir
			}
			if entry.IsDir() {
				return nil
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			relative, _ := filepath.Rel(dir, path)
			held[filepath.ToSlash(relative)] = string(content)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
	two := "git switch -q -c other\n"
	cases := []struct {
		name   string
		script string
	}{
		{name: "a staged deletion with its file left", script: "write f \"a\\n\"\nwrite keep \"k\\n\"\ngit add f keep\ngit commit -q -m one\n" + two +
			"git rm -q f\ngit commit -q -m two\ngit switch -q main\ngit rm -q --cached f"},
		{name: "a staged deletion the target agrees with", script: "write f \"a\\n\"\nwrite keep \"k\\n\"\ngit add f keep\ngit commit -q -m one\n" + two +
			"git rm -q f\ngit commit -q -m two\ngit switch -q main\ngit rm -q f"},
		{name: "the index holding the target's side, its file changed after", script: "write f \"one\\n\"\ngit add f\ngit commit -q -m one\n" + two +
			"write f \"two\\n\"\ngit commit -q -a -m two\ngit switch -q main\nwrite f \"two\\n\"\ngit add f\nwrite f \"three\\n\""},
		{name: "a new file staged as the target holds it", script: "write keep \"k\\n\"\ngit add keep\ngit commit -q -m one\n" + two +
			"write new \"n\\n\"\ngit add new\ngit commit -q -m two\ngit switch -q main\nwrite new \"n\\n\"\ngit add new"},
		{name: "staged unlike either side beside a dirty file and a staged deletion", script: "write a \"one\\n\"\nwrite b \"one\\n\"\nwrite c \"one\\n\"\ngit add a b c\ngit commit -q -m one\n" + two +
			"write a \"two\\n\"\nwrite b \"two\\n\"\nwrite c \"two\\n\"\ngit commit -q -a -m two\ngit switch -q main\nwrite a \"three\\n\"\ngit add a\nwrite b \"dirty\\n\"\ngit rm -q --cached c"},
		{name: "an untracked file in a new path's way", script: "write keep \"k\\n\"\ngit add keep\ngit commit -q -m one\n" + two +
			"write new \"from other\\n\"\ngit add new\ngit commit -q -m two\ngit switch -q main\nwrite new \"untracked here\\n\""},
		{name: "a clean switch carrying a change to a path both hold alike", script: "write same \"s\\n\"\nwrite f \"one\\n\"\ngit add same f\ngit commit -q -m one\n" + two +
			"write f \"two\\n\"\ngit commit -q -a -m two\ngit switch -q main\nwrite same \"s, changed\\n\""},
	}
	for _, c := range cases {
		stockDir := t.TempDir()
		gitStatusStock(t, stockDir, "init", "-q")
		gitStatusPlay(t, stockDir, c.script)
		bundledDir, fileSystem := gitWorldWorktree(t)
		gitStatusStock(t, bundledDir, "init", "-q")
		gitStatusPlay(t, bundledDir, c.script)
		wantOut, wantErr, wantCode := stock(stockDir, "switch", "other")
		result := sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{FileSystem: fileSystem, Dir: bundledDir, Args: []string{"switch", "other"}})
		if result.ExitCode != wantCode || result.Stdout != wantOut || result.Stderr != wantErr {
			t.Errorf("%s:\n--- stock git %d\n%s%s--- bundled git %d\n%s%s", c.name, wantCode, wantOut, wantErr, result.ExitCode, result.Stdout, result.Stderr)
			continue
		}
		wantStatus, _, _ := stock(stockDir, "status", "--porcelain", "-b")
		gotStatus, _, _ := stock(bundledDir, "status", "--porcelain", "-b")
		if wantStatus != gotStatus {
			t.Errorf("%s, the status after:\n--- stock git\n%s--- bundled git\n%s", c.name, wantStatus, gotStatus)
		}
		if want, got := files(stockDir), files(bundledDir); !reflect.DeepEqual(want, got) {
			t.Errorf("%s, the files after:\n--- stock git\n%v\n--- bundled git\n%v", c.name, want, got)
		}
	}
}
