//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-05's log and show tests (DESIGN-COMPUTE §13.5's log and show rows): on a history stock git made with fixed
// dates, every log form and show of a commit and of <rev>:<path> read as stock git's, %cr under a fake clock against
// stock git at the same now (GIT_TEST_DATE_NOW), where the host has git.

package sidecar_test

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Stock git's output with now fixed, for %cr.
func gitLogStock(t *testing.T, dir string, now int64, args ...string) string {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, append([]string{"-c", "core.abbrev=7"}, args...)...)
	command.Dir = dir
	command.Env = []string{
		"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH"),
		"GIT_TEST_DATE_NOW=" + strconv.FormatInt(now, 10),
	}
	out, err := command.Output()
	if err != nil {
		t.Fatalf("git %s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

// A history of commits at spread dates, a rename and a removal among them, made by stock git.
func gitLogHistory(t *testing.T) (string, sidecar.GitFileSystem) {
	t.Helper()
	dir, fileSystem := gitWorldWorktree(t)
	gitStatusStock(t, dir, "init", "-q")
	steps := []struct {
		when    int64
		message string
		script  string
		// kept as written, blank lines and spaces among them, as an imported commit's message may be
		verbatim bool
	}{
		{when: 1767225600, message: "first", script: "write a.txt \"one\\n\"\nwrite docs/guide.md \"a guide\\nwith lines\\n\""},
		{when: 1767225600 + 3600, message: "second: a longer subject line", script: "write a.txt \"one\\ntwo\\n\""},
		{when: 1767225600 + 86400*3, message: "third", script: "git mv docs/guide.md docs/manual.md\nwrite b.txt \"bee\\n\""},
		{when: 1767225600 + 86400*40, message: "fourth\n\nwith a body\nof two lines", script: "git rm -q a.txt"},
		{when: 1767225600 + 86400*400, message: "fifth", script: "write docs/manual.md \"a guide\\nwith lines\\nand more\\n\""},
		{when: 1767225600 + 86400*401, message: "\n \n  sixth,  spaced \t\nits\tsecond line\n\nits body,\ttabbed\tthrice\t!\n", script: "write b.txt \"bee\\nsix\\n\"", verbatim: true},
	}
	for _, step := range steps {
		gitStatusPlay(t, dir, step.script)
		gitStatusStock(t, dir, "add", "-A")
		date := "@" + strconv.FormatInt(step.when, 10) + " +0000"
		gitPath, _ := exec.LookPath("git")
		commitArgs := []string{"-c", "user.name=corpus", "-c", "user.email=corpus@example.com", "commit", "-q", "-m", step.message}
		if step.verbatim {
			commitArgs = append(commitArgs, "--cleanup=verbatim")
		}
		command := exec.Command(gitPath, commitArgs...)
		command.Dir = dir
		command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C",
			"PATH=" + os.Getenv("PATH"), "GIT_AUTHOR_DATE=" + date, "GIT_COMMITTER_DATE=" + date}
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("commit: %v: %s", err, out)
		}
	}
	return dir, fileSystem
}

// Every log form §13.5 names, and show, the same as stock git's under one fixed now.
func TestLogFormatParity(t *testing.T) {
	dir, fileSystem := gitLogHistory(t)
	now := int64(1767225600 + 86400*800)
	forms := [][]string{
		{"log"}, {"log", "--oneline"}, {"log", "-n", "2"}, {"log", "-3", "--oneline"}, {"log", "--stat"},
		{"log", "--format=%H %h %s %an %ad %cr"}, {"log", "--oneline", "HEAD~2"}, {"log", "--oneline", "--", "docs/manual.md"},
		{"log", "--oneline", "--", "a.txt"}, {"show"}, {"show", "HEAD~2"}, {"show", "HEAD~3:a.txt"}, {"show", "HEAD:docs"},
		{"log", "--format=%h|%s|%cr", "-n", "1", "HEAD~1"}, {"log", "--oneline", "--stat"}, {"log", "--format=%h %s", "--stat"},
		{"show", "HEAD~4"}, {"show", "HEAD~1", "HEAD~3"},
	}
	wants := []string{}
	for _, form := range forms {
		wants = append(wants, gitLogStock(t, dir, now, form...))
	}
	settings := sidecar.DefaultGitSettings()
	settings.Clock = sidecartest.NewFakeClock(time.Unix(now, 0))
	for index, form := range forms {
		result := sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{FileSystem: fileSystem, Settings: settings, Args: form})
		if result.ExitCode != 0 {
			t.Fatalf("git %s: %d %s", strings.Join(form, " "), result.ExitCode, result.Stderr)
		}
		if result.Stdout != wants[index] {
			t.Errorf("git %s:\n--- stock git\n%s--- bundled git\n%s", strings.Join(form, " "), wants[index], result.Stdout)
		}
	}
}
