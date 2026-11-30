//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-06's merge tests (DESIGN-COMPUTE §13.5's merge row, §19.7): each scenario of testdata/git/merge/ is played in
// two repositories alike, stock git merges in one with merge.conflictStyle=diff3 and the bundled git in the other, and
// both leave the same answer, worktree, index, merge files and, for a clean merge, the same tree and parents, where the
// host has git; a binary conflict keeps both versions beside its path (§13.5's rule, held to the design, not git); and
// --abort gives back the worktree and index the merge found.

package sidecar_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The time a scenario's commits are dated at before its first `date` step.
const gitMergeCorpusTime = int64(1767225600)

// Stock git in dir as the corpus runs it, its commits dated at seconds: its stdout, its stderr and its exit status.
func gitMergeStock(t *testing.T, dir string, seconds int64, args ...string) (string, string, int) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	date := "@" + strconv.FormatInt(seconds, 10) + " +0000"
	command := exec.Command(gitPath, append([]string{"-c", "user.name=corpus", "-c", "user.email=corpus@example.com", "-c", "init.defaultBranch=main"}, args...)...)
	command.Dir = dir
	command.Env = []string{
		"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_DATE=" + date, "GIT_COMMITTER_DATE=" + date,
	}
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	command.Stdout, command.Stderr = stdout, stderr
	err = command.Run()
	exit := 0
	if failed, ok := err.(*exec.ExitError); ok {
		exit = failed.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), exit
}

// Plays a merge scenario in dir with stock git: gitStatusPlay's steps, `date <seconds>` dating the commits after it,
// and `git-ok <args>`, git let fail. Answers the time it ended at.
func gitMergePlay(t *testing.T, dir string, script string) int64 {
	t.Helper()
	seconds := gitMergeCorpusTime
	for number, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verb, rest, _ := strings.Cut(line, " ")
		switch verb {
		case "date":
			parsed, err := strconv.ParseInt(rest, 10, 64)
			if err != nil {
				t.Fatalf("line %d: %v", number+1, err)
			}
			seconds = parsed
		case "git", "git-ok":
			out, errText, exit := gitMergeStock(t, dir, seconds, strings.Fields(rest)...)
			if exit != 0 && verb == "git" {
				t.Fatalf("line %d: git %s: %d: %s%s", number+1, rest, exit, out, errText)
			}
		default:
			gitStatusPlay(t, dir, line)
		}
	}
	return seconds
}

// Every file of the worktree under dir but .git, by path: its content, a link's target, and whether it is executable.
func gitMergeWorktreeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(dir, name)
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := os.Lstat(name)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(name)
			if err != nil {
				return err
			}
			files[relative] = "link " + target
		default:
			content, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			files[relative] = strconv.FormatBool(info.Mode().Perm()&0o100 != 0) + " " + string(content)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// A file of the merge's under .git, "<none>" where it stands not.
func gitMergeFile(dir string, name string) string {
	content, err := os.ReadFile(filepath.Join(dir, ".git", name))
	if err != nil {
		return "<none>"
	}
	return string(content)
}

// The bundled git's porcelain over the worktree at dir, committing as the corpus's agent at seconds.
func gitMergeBundled(t *testing.T, fileSystem sidecar.GitFileSystem, dir string, seconds int64, args ...string) *sidecar.GitResult {
	t.Helper()
	settings := sidecar.DefaultGitSettings()
	settings.Clock = sidecartest.NewFakeClock(time.Unix(seconds, 0))
	return sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{
		FileSystem: fileSystem, Dir: dir, Settings: settings, Args: args,
		Committer: &sidecar.GitCommitter{ClientId: sidecar.NewId(), Name: "corpus"},
	})
}

// Every scenario: stock git's merge of feature into main beside the bundled git's.
func TestMergeParityCorpus(t *testing.T) {
	scenarios, err := filepath.Glob(filepath.Join("testdata", "git", "merge", "*.txt"))
	if err != nil || len(scenarios) < 30 {
		t.Fatalf("the corpus holds %d scenarios, not the 30 it was written with: %v", len(scenarios), err)
	}
	for _, scenario := range scenarios {
		name := filepath.Base(scenario)
		script, err := os.ReadFile(scenario)
		if err != nil {
			t.Fatal(err)
		}
		stockDir := filepath.Join(t.TempDir(), "stock")
		if err := os.MkdirAll(stockDir, 0o755); err != nil {
			t.Fatal(err)
		}
		bundledDir, fileSystem := gitWorldWorktree(t)
		gitMergeStock(t, stockDir, gitMergeCorpusTime, "init", "-q")
		gitMergeStock(t, bundledDir, gitMergeCorpusTime, "init", "-q")
		seconds := gitMergePlay(t, stockDir, string(script))
		gitMergePlay(t, bundledDir, string(script))
		stockHead, _, _ := gitMergeStock(t, stockDir, seconds, "rev-parse", "HEAD")
		bundledHead, _, _ := gitMergeStock(t, bundledDir, seconds, "rev-parse", "HEAD")
		if stockHead != bundledHead {
			t.Fatalf("%s: the two plays left HEAD at %s and %s", name, stockHead, bundledHead)
		}

		stdout, stderr, exit := gitMergeStock(t, stockDir, seconds, "-c", "merge.conflictStyle=diff3", "merge", "feature")
		result := gitMergeBundled(t, fileSystem, bundledDir, seconds, "merge", "feature")
		if result.ExitCode != exit || result.Stdout != stdout {
			t.Errorf("%s: the merge's answer:\n--- stock git (%d)\n%s%s--- bundled git (%d)\n%s%s", name, exit, stdout, stderr, result.ExitCode, result.Stdout, result.Stderr)
			continue
		}
		stockFiles, bundledFiles := gitMergeWorktreeFiles(t, stockDir), gitMergeWorktreeFiles(t, bundledDir)
		for path, content := range stockFiles {
			if bundledFiles[path] != content {
				t.Errorf("%s: %s reads\n--- stock git\n%s\n--- bundled git\n%s", name, path, content, bundledFiles[path])
			}
		}
		for path := range bundledFiles {
			if _, ok := stockFiles[path]; !ok {
				t.Errorf("%s: the bundled git's worktree holds %s, stock git's does not", name, path)
			}
		}
		stockIndex, _, _ := gitMergeStock(t, stockDir, seconds, "ls-files", "-s")
		bundledIndex, _, _ := gitMergeStock(t, bundledDir, seconds, "ls-files", "-s")
		if stockIndex != bundledIndex {
			t.Errorf("%s: the index:\n--- stock git\n%s--- bundled git\n%s", name, stockIndex, bundledIndex)
		}
		for _, file := range []string{"MERGE_HEAD", "MERGE_MSG", "MERGE_MODE"} {
			if stock, bundled := gitMergeFile(stockDir, file), gitMergeFile(bundledDir, file); stock != bundled {
				t.Errorf("%s: %s reads %q, the bundled git's %q", name, file, stock, bundled)
			}
		}
		stockStatus, _, _ := gitMergeStock(t, stockDir, seconds, "status", "--porcelain")
		bundledStatus, _, _ := gitMergeStock(t, bundledDir, seconds, "status", "--porcelain")
		if stockStatus != bundledStatus {
			t.Errorf("%s: stock git's status:\n--- of stock git's merge\n%s--- of the bundled git's\n%s", name, stockStatus, bundledStatus)
		}
		ownStatus := gitMergeBundled(t, fileSystem, bundledDir, seconds, "status", "--porcelain")
		if ownStatus.Stdout != stockStatus {
			t.Errorf("%s: the bundled git's status:\n--- stock git\n%s--- bundled git\n%s", name, stockStatus, ownStatus.Stdout)
		}
		if exit == 0 {
			for _, rev := range []string{"HEAD^{tree}", "HEAD^1", "HEAD^2"} {
				stockRev, _, stockExit := gitMergeStock(t, stockDir, seconds, "rev-parse", "-q", "--verify", rev)
				bundledRev, _, bundledExit := gitMergeStock(t, bundledDir, seconds, "rev-parse", "-q", "--verify", rev)
				if stockRev != bundledRev || stockExit != bundledExit {
					t.Errorf("%s: %s is %q, the bundled git's %q", name, rev, stockRev, bundledRev)
				}
			}
			stockMessage, _, _ := gitMergeStock(t, stockDir, seconds, "log", "-1", "--format=%B")
			bundledMessage, _, _ := gitMergeStock(t, bundledDir, seconds, "log", "-1", "--format=%B")
			if stockMessage != bundledMessage {
				t.Errorf("%s: the commit's message %q, the bundled git's %q", name, stockMessage, bundledMessage)
			}
		}
		if _, errText, fsckExit := gitMergeStock(t, bundledDir, seconds, "fsck", "--no-dangling"); fsckExit != 0 {
			t.Errorf("%s: stock git's fsck of the bundled git's merge: %s", name, errText)
		}
	}
}

// A binary file both sides changed is a conflict whose versions are kept as <path>.ours and <path>.theirs, ours staying
// at the path and the index holding all three stages; the agent chooses one, adds it and commits the merge, whose
// parents are HEAD and the commit merged, ours first.
func TestBinaryConflictKeepsOursAndTheirs(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	_ = gitPath
	dir, fileSystem := gitWorldWorktree(t)
	gitMergeStock(t, dir, gitMergeCorpusTime, "init", "-q")
	gitMergePlay(t, dir, strings.Join([]string{
		`write image.bin "head\x00base"`,
		`write notes.txt "1\n2\n3\n"`,
		"git add -A",
		"git commit -q -m base",
		"git switch -q -c feature",
		`write image.bin "head\x00theirs"`,
		"git commit -q -a -m theirs",
		"git switch -q main",
		`write image.bin "head\x00ours"`,
		`write notes.txt "1\n2\nthree\n"`,
		"git commit -q -a -m ours",
	}, "\n"))
	result := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "feature")
	if result.ExitCode != 1 {
		t.Fatalf("a binary conflict answered %d: %s%s", result.ExitCode, result.Stdout, result.Stderr)
	}
	for _, line := range []string{
		"warning: Cannot merge binary files: image.bin (HEAD vs. feature); both versions are kept as image.bin.ours and image.bin.theirs",
		"CONFLICT (content): Merge conflict in image.bin",
		"Automatic merge failed; fix conflicts and then commit the result.",
	} {
		if !strings.Contains(result.Stdout, line+"\n") {
			t.Fatalf("the merge does not say %q:\n%s", line, result.Stdout)
		}
	}
	details, ok := result.Details.(*sidecar.GitMergeDetails)
	if !ok || len(details.Conflicts) != 1 || details.Conflicts[0].Kind != sidecar.GitMergeConflictBinary ||
		details.Conflicts[0].KeptOurs != "image.bin.ours" || details.Conflicts[0].KeptTheirs != "image.bin.theirs" {
		t.Fatalf("the details: %#v", result.Details)
	}
	files := gitMergeWorktreeFiles(t, dir)
	if files["image.bin"] != "false head\x00ours" || files["image.bin.ours"] != "false head\x00ours" || files["image.bin.theirs"] != "false head\x00theirs" {
		t.Fatalf("the worktree holds %q", files)
	}
	index, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "ls-files", "-s", "image.bin")
	if strings.Count(index, "\timage.bin\n") != 3 {
		t.Fatalf("the index holds %q", index)
	}
	status := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "status")
	if !strings.Contains(status.Stdout, "You have unmerged paths.") || !strings.Contains(status.Stdout, "\tboth modified:   image.bin\n") {
		t.Fatalf("status reads:\n%s", status.Stdout)
	}
	// a commit is refused while the conflict stands; the agent takes theirs and concludes
	if refused := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "commit", "-m", "x"); refused.ExitCode == 0 {
		t.Fatal("a commit with an unmerged path was made")
	}
	if err := os.Rename(filepath.Join(dir, "image.bin.theirs"), filepath.Join(dir, "image.bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "image.bin.ours")); err != nil {
		t.Fatal(err)
	}
	gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "add", "image.bin")
	if all := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "status"); !strings.Contains(all.Stdout, "All conflicts fixed but you are still merging.") {
		t.Fatalf("status after the resolution reads:\n%s", all.Stdout)
	}
	committed := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "commit")
	if committed.ExitCode != 0 || !strings.Contains(committed.Stdout, "] Merge branch 'feature'") {
		t.Fatalf("the merge's commit: %d: %s%s", committed.ExitCode, committed.Stdout, committed.Stderr)
	}
	parents, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "log", "-1", "--format=%P")
	ours, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "rev-parse", "HEAD^1")
	theirs, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "rev-parse", "feature")
	if parents != strings.TrimSpace(ours)+" "+theirs {
		t.Fatalf("the merge's parents are %q, want ours then theirs: %q %q", parents, ours, theirs)
	}
	if content, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "show", "HEAD:image.bin"); content != "head\x00theirs" {
		t.Fatalf("the merge holds image.bin as %q", content)
	}
	if gitMergeFile(dir, "MERGE_HEAD") != "<none>" {
		t.Fatal("MERGE_HEAD stands after the merge's commit")
	}
	if _, errText, exit := gitMergeStock(t, dir, gitMergeCorpusTime, "fsck", "--no-dangling"); exit != 0 {
		t.Fatalf("stock git's fsck: %s", errText)
	}
}

// --abort gives back every file and index entry the merge found, local changes in paths it did not touch kept, the
// kept versions and the merge's files gone; a merge over a file with local changes is refused before it writes.
func TestMergeAbortRestoresExactly(t *testing.T) {
	dir, fileSystem := gitWorldWorktree(t)
	gitMergeStock(t, dir, gitMergeCorpusTime, "init", "-q")
	gitMergePlay(t, dir, strings.Join([]string{
		`write conflict.txt "a\nb\nc\n"`,
		`write image.bin "x\x00base"`,
		`write gone.txt "theirs deletes me\n"`,
		`write local.txt "local\n"`,
		`write sub/merged.txt "1\n2\n3\n4\n5\n6\n"`,
		"git add -A",
		"git commit -q -m base",
		"git switch -q -c feature",
		`write conflict.txt "a\nB2\nc\n"`,
		`write image.bin "x\x00theirs"`,
		`write sub/merged.txt "1\n2\n3\n4\n5\nsix\n"`,
		`write sub/added.txt "theirs adds me\n"`,
		"git rm -q gone.txt",
		"git add -A",
		"git commit -q -m theirs",
		"git switch -q main",
		`write conflict.txt "a\nB1\nc\n"`,
		`write image.bin "x\x00ours"`,
		`write sub/merged.txt "one\n2\n3\n4\n5\n6\n"`,
		"git commit -q -a -m ours",
		`write local.txt "local, not staged\n"`,
	}, "\n"))
	beforeFiles := gitMergeWorktreeFiles(t, dir)
	beforeIndex, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "ls-files", "-s")
	beforeHead, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "rev-parse", "HEAD")

	merged := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "feature")
	if merged.ExitCode != 1 {
		t.Fatalf("the merge answered %d: %s%s", merged.ExitCode, merged.Stdout, merged.Stderr)
	}
	if gitMergeWorktreeFiles(t, dir)["sub/added.txt"] == "" || gitMergeFile(dir, "MERGE_HEAD") == "<none>" {
		t.Fatal("the merge left neither theirs' file nor MERGE_HEAD")
	}
	// another merge, or a switch, waits on this one
	if again := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "feature"); again.ExitCode != 128 || !strings.Contains(again.Stderr, "Merging is not possible because you have unmerged files.") {
		t.Fatalf("a second merge answered %d: %s", again.ExitCode, again.Stderr)
	}
	aborted := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "--abort")
	if aborted.ExitCode != 0 {
		t.Fatalf("--abort answered %d: %s", aborted.ExitCode, aborted.Stderr)
	}
	afterFiles := gitMergeWorktreeFiles(t, dir)
	for path, content := range beforeFiles {
		if afterFiles[path] != content {
			t.Errorf("%s reads %q after --abort, %q before the merge", path, afterFiles[path], content)
		}
	}
	for path := range afterFiles {
		if _, ok := beforeFiles[path]; !ok {
			t.Errorf("%s stands after --abort", path)
		}
	}
	afterIndex, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "ls-files", "-s")
	afterHead, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "rev-parse", "HEAD")
	if afterIndex != beforeIndex || afterHead != beforeHead {
		t.Fatalf("after --abort the index reads\n%s\nand HEAD %s; before the merge\n%s\nand %s", afterIndex, afterHead, beforeIndex, beforeHead)
	}
	for _, file := range []string{"MERGE_HEAD", "MERGE_MSG", "MERGE_MODE", "ur/merge"} {
		if gitMergeFile(dir, file) != "<none>" {
			t.Errorf("%s stands after --abort", file)
		}
	}
	if status, _, _ := gitMergeStock(t, dir, gitMergeCorpusTime, "status", "--porcelain"); status != " M local.txt\n" {
		t.Fatalf("stock git's status after --abort: %q", status)
	}
	if none := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "--abort"); none.ExitCode != 128 || !strings.Contains(none.Stderr, "There is no merge to abort (MERGE_HEAD missing)") {
		t.Fatalf("--abort with no merge answered %d: %s", none.ExitCode, none.Stderr)
	}

	// a merge over a tracked file's local change it would overwrite is refused, and writes nothing
	if err := os.WriteFile(filepath.Join(dir, "sub", "merged.txt"), []byte("a local change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	blockedFiles := gitMergeWorktreeFiles(t, dir)
	blocked := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "feature")
	if blocked.ExitCode != 2 || !strings.Contains(blocked.Stderr, "error: Your local changes to the following files would be overwritten by merge:\n\tsub/merged.txt\n") {
		t.Fatalf("a merge over a local change answered %d: %s", blocked.ExitCode, blocked.Stderr)
	}
	if files := gitMergeWorktreeFiles(t, dir); len(files) != len(blockedFiles) || files["sub/merged.txt"] != blockedFiles["sub/merged.txt"] {
		t.Fatalf("a refused merge wrote: %q", files)
	}
	if gitMergeFile(dir, "MERGE_HEAD") != "<none>" {
		t.Fatal("a refused merge left MERGE_HEAD")
	}
	// a staged change is refused too, as ort refuses one
	gitMergeStock(t, dir, gitMergeCorpusTime, "add", "sub/merged.txt")
	staged := gitMergeBundled(t, fileSystem, dir, gitMergeCorpusTime, "merge", "feature")
	if staged.ExitCode != 2 || !strings.Contains(staged.Stderr, "error: Your local changes to the following files would be overwritten by merge:\n  sub/merged.txt\n") {
		t.Fatalf("a merge over a staged change answered %d: %s", staged.ExitCode, staged.Stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "index.lock")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused merge left the index lock: %v", err)
	}
}
