//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// ur git worktree against stock git's (DESIGN-COMPUTE §13.5's worktree row, §52.8's Q-JJ-7): the same commands make the
// same worktrees, each git reads the other's, a linked worktree shares its repository's untrusted mark, its place in
// the device's store and the roots gc keeps, and a link that is not named back opens nothing.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Runs ur git in directory as the daemon does, a linked worktree opened with its repository.
func gitWorktreeTestRun(t *testing.T, settings *GitSettings, directory string, args ...string) *GitResult {
	t.Helper()
	fileSystemOf := func(dir string) (GitFileSystem, func() error, error) { return NewGitOsFileSystem(dir, nil) }
	opened, err := openGitWorktree(directory, fileSystemOf)
	if err != nil {
		return &GitResult{Stderr: err.Error(), ExitCode: 128}
	}
	defer opened.close()
	return GitRun(t.Context(), &GitRunArgs{
		FileSystem: opened.GitFileSystem, Dir: directory, Settings: settings, Args: args,
		Committer: &GitCommitter{ClientId: testNetworkId, Name: "agent one"}, Worktrees: gitDaemonWorktrees(opened, directory, fileSystemOf),
	})
}

// A repository of two commits, a tag and a second branch, made by stock git at root/main.
func gitWorktreeTestRepository(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(root, "main")
	if err := os.MkdirAll(filepath.Join(main, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitStock(t, main, "init", "-q", "-b", "main")
	for _, content := range []string{"one\n", "two\n"} {
		for _, name := range []string{"a.txt", "dir/run.sh"} {
			if err := os.WriteFile(filepath.Join(main, name), []byte(name+" "+content), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		gitStock(t, main, "add", "-A")
		gitStock(t, main, "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "commit "+strings.TrimSpace(content))
	}
	gitStock(t, main, "branch", "other", "HEAD~1")
	return main
}

// The same commands, run by ur git in one copy of a repository and by stock git in another, leave the same worktrees,
// answers and refusals; stock git reads ur git's as its own, and a commit made in a linked one is the repository's.
func TestWorktreeCommandsMatchStockGit(t *testing.T) {
	settings := DefaultGitSettings()
	ours := gitWorktreeTestRepository(t)
	stock := filepath.Join(filepath.Dir(ours), "stock", "main")
	if err := os.CopyFS(stock, os.DirFS(ours)); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		in     string
		args   []string
		refuse bool
	}{
		{in: "main", args: []string{"list"}},
		{in: "main", args: []string{"add", "../feature"}},
		{in: "main", args: []string{"add", "-b", "topic", "../named", "HEAD~1"}},
		{in: "main", args: []string{"add", "../old", "other"}},
		{in: "main", args: []string{"add", "--detach", "../loose"}},
		{in: "main", args: []string{"add", "../nested/other", "HEAD~1"}},
		{in: "main", args: []string{"list"}},
		{in: "feature", args: []string{"list", "--porcelain"}},
		{in: "main", args: []string{"add", "../again", "other"}, refuse: true},
		{in: "main", args: []string{"add", "../again", "main"}, refuse: true},
		{in: "feature", args: []string{"add", "../again", "main"}, refuse: true},
		{in: "main", args: []string{"add", "../feature", "HEAD~1"}, refuse: true},
		{in: "main", args: []string{"add", "../again", "nothing-of-that-name"}, refuse: true},
		{in: "main", args: []string{"add", "-b", "main", "../again"}, refuse: true},
		{in: "main", args: []string{"remove", "../main"}, refuse: true},
		{in: "main", args: []string{"remove", "../nowhere"}, refuse: true},
		{in: "feature", args: []string{"remove", "../named"}},
		{in: "main", args: []string{"remove", "../loose"}},
		{in: "main", args: []string{"list"}},
	} {
		oursIn, stockIn := filepath.Join(filepath.Dir(ours), step.in), filepath.Join(filepath.Dir(stock), step.in)
		result := gitWorktreeTestRun(t, settings, oursIn, append([]string{"worktree"}, step.args...)...)
		if step.refuse {
			stockErr := gitStockCommand(t, stockIn, append([]string{"worktree"}, step.args...)...).Run()
			if result.ExitCode == 0 || stockErr == nil {
				t.Fatalf("worktree %q: %d %s, and stock git's %v", step.args, result.ExitCode, result.Stderr, stockErr)
			}
			continue
		}
		if result.ExitCode != 0 {
			t.Fatalf("worktree %q: %d: %s", step.args, result.ExitCode, result.Stderr)
		}
		out := gitStock(t, stockIn, append([]string{"worktree"}, step.args...)...)
		if step.args[0] == "list" {
			if want := strings.ReplaceAll(out, filepath.Dir(stock), filepath.Dir(ours)); len(step.args) == 2 && result.Stdout != want {
				t.Fatalf("worktree %q answers\n%s\nwant\n%s", step.args, result.Stdout, want)
			} else if strings.Join(strings.Fields(result.Stdout), " ") != strings.Join(strings.Fields(want), " ") {
				t.Fatalf("worktree %q answers\n%s\nwant\n%s", step.args, result.Stdout, want)
			}
			if read := gitStock(t, oursIn, append([]string{"worktree"}, step.args...)...); read != strings.ReplaceAll(out, filepath.Dir(stock), filepath.Dir(ours)) {
				t.Fatalf("stock git lists ur git's worktrees as\n%s\nwant\n%s", read, out)
			}
		}
	}
	for _, refs := range []string{"for-each-ref", "worktree prune -n -v"} {
		if held, want := gitStock(t, ours, strings.Fields(refs)...), gitStock(t, stock, strings.Fields(refs)...); held != want {
			t.Fatalf("%s: %q, want %q", refs, held, want)
		}
	}
	for _, name := range []string{"feature", "old", "nested/other"} {
		dir := filepath.Join(filepath.Dir(ours), name)
		if status := gitStock(t, dir, "status", "--porcelain"); status != "" {
			t.Fatalf("stock git's status of %s: %q", name, status)
		}
		if result := gitWorktreeTestRun(t, settings, dir, "status", "-s"); result.ExitCode != 0 || result.Stdout != "" {
			t.Fatalf("ur git's status of %s: %d %q%s", name, result.ExitCode, result.Stdout, result.Stderr)
		}
		held, err := os.ReadFile(filepath.Join(dir, "dir/run.sh"))
		want, stockErr := os.ReadFile(filepath.Join(filepath.Dir(stock), name, "dir/run.sh"))
		if err != nil || stockErr != nil || string(held) != string(want) {
			t.Fatalf("%s holds %q, want %q: %v %v", name, held, want, err, stockErr)
		}
		if info, err := os.Stat(filepath.Join(dir, "dir/run.sh")); err != nil || info.Mode().Perm()&0o100 == 0 {
			t.Fatalf("%s/dir/run.sh is no executable: %v", name, err)
		}
	}

	// a commit in the linked worktree is on its branch in the main one, which merges it
	feature := filepath.Join(filepath.Dir(ours), "feature")
	if err := os.WriteFile(filepath.Join(feature, "new.txt"), []byte("made beside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if result := gitWorktreeTestRun(t, settings, ours, "worktree", "remove", "../feature"); result.ExitCode == 0 {
		t.Fatal("a worktree with an untracked file was removed")
	}
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-m", "in the linked worktree"}} {
		if result := gitWorktreeTestRun(t, settings, feature, args...); result.ExitCode != 0 {
			t.Fatalf("%q in the linked worktree: %s", args, result.Stderr)
		}
	}
	for _, args := range [][]string{{"switch", "feature"}, {"branch", "-D", "feature"}} {
		if result := gitWorktreeTestRun(t, settings, ours, args...); result.ExitCode == 0 || !strings.Contains(result.Stderr, "worktree 'feature'") {
			t.Fatalf("%q of a branch the linked worktree is on: %d %s", args, result.ExitCode, result.Stderr)
		}
	}
	if result := gitWorktreeTestRun(t, settings, feature, "switch", "main"); result.ExitCode == 0 || !strings.Contains(result.Stderr, "main-worktree") {
		t.Fatalf("a switch to the main worktree's branch: %d %s", result.ExitCode, result.Stderr)
	}
	if status := gitStock(t, ours, "status", "--porcelain"); status != "" {
		t.Fatalf("the main worktree's status: %q", status)
	}
	if result := gitWorktreeTestRun(t, settings, ours, "merge", "feature"); result.ExitCode != 0 {
		t.Fatalf("the merge: %s", result.Stderr)
	}
	if held, err := os.ReadFile(filepath.Join(ours, "new.txt")); err != nil || string(held) != "made beside\n" {
		t.Fatalf("the main worktree holds %q, %v", held, err)
	}
	if result := gitWorktreeTestRun(t, settings, ours, "worktree", "remove", "../feature"); result.ExitCode != 0 {
		t.Fatalf("the removal: %s", result.Stderr)
	}
	if _, err := os.Lstat(feature); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the removed worktree's directory: %v", err)
	}
	gitStock(t, ours, "fsck", "--strict", "--no-dangling")
}

// A linked worktree carries its repository's untrusted mark and gives it its own, borrows the device's store through
// its registration, and holds there what only its HEAD or its index names.
func TestWorktreeSharesMarkAndStore(t *testing.T) {
	ctx := t.Context()
	settings := DefaultGitSettings()
	main := gitWorktreeTestRepository(t)
	directory := filepath.Join(filepath.Dir(main), "store.git")
	linkedDirectory := filepath.Join(filepath.Dir(main), "linked")
	if result := gitWorktreeTestRun(t, settings, main, "worktree", "add", "--detach", "../linked"); result.ExitCode != 0 {
		t.Fatal(result.Stderr)
	}
	open := func(directory string) *gitOpenedWorktree {
		t.Helper()
		opened, err := openGitWorktree(directory, func(dir string) (GitFileSystem, func() error, error) { return NewGitOsFileSystem(dir, nil) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { opened.close() })
		return opened
	}
	mainFiles, linkedFiles := open(main), open(linkedDirectory)
	if gitWorktreeUntrusted(mainFiles) || gitWorktreeUntrusted(linkedFiles) || linkedFiles.mainDirectory != main || linkedFiles.linkedName != "linked" {
		t.Fatalf("before the mark: %v %v, the linked one's repository at %s", gitWorktreeUntrusted(mainFiles), gitWorktreeUntrusted(linkedFiles), linkedFiles.mainDirectory)
	}
	if err := gitMarkUntrusted(linkedFiles); err != nil {
		t.Fatal(err)
	}
	if !gitWorktreeUntrusted(mainFiles) || !gitWorktreeUntrusted(linkedFiles) {
		t.Fatal("the mark is one worktree's alone")
	}
	if result := gitWorktreeTestRun(t, settings, main, "worktree", "add", "../later", "-b", "later"); result.ExitCode != 0 || !gitWorktreeUntrusted(open(filepath.Join(filepath.Dir(main), "later"))) {
		t.Fatalf("a worktree made of a marked repository carries no mark: %s", result.Stderr)
	}

	// everything is pushed, so the store takes it, and then the branch goes back: only the linked HEAD holds the last
	clock := &gitStoreTestClock{now: time.Now()}
	settings.Clock = clock
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: linkedFiles.GitFileSystem, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.borrowFrom(directory, linkedFiles.mainDirectory, false, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	head, err := repository.refs.ResolveHead()
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.refs.Set("refs/remotes/origin/main", *head); err != nil {
		t.Fatal(err)
	}
	if err := repository.settle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := repository.refs.Delete("refs/remotes/origin/main", head); err != nil {
		t.Fatal(err)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}
	gitStock(t, main, "update-ref", "refs/heads/main", "HEAD~1")
	gitStock(t, main, "update-ref", "-d", "refs/heads/later")
	store := gitStoreTestOpen(t, directory, settings)
	worktrees, err := store.worktrees()
	if err != nil || len(worktrees) != 1 {
		t.Fatalf("%d registered, %v", len(worktrees), err)
	}
	for id := range worktrees {
		// as though it had registered nothing: its files alone say what it stands on
		if err := store.register(id, &gitStoreWorktree{Directory: main, SeenMs: clock.now.UnixMilli()}, []EvsGitOid{}); err != nil {
			t.Fatal(err)
		}
	}
	clock.now = clock.now.Add(settings.StorePruneAge + time.Hour)
	if _, err := store.upkeep(ctx, &gitStoreUpkeepArgs{prune: true, now: true}); err != nil {
		t.Fatal(err)
	}
	if held, err := gitStoreTestOpen(t, directory, settings).has(*head); err != nil || !held {
		t.Fatalf("the linked worktree's HEAD was pruned: %v", err)
	}
	gitStock(t, linkedDirectory, "fsck", "--full", "--strict", "--no-dangling")
}

// A .git file opens a repository only where the repository names that worktree back.
func TestWorktreeLinkMustAgree(t *testing.T) {
	settings := DefaultGitSettings()
	main := gitWorktreeTestRepository(t)
	root := filepath.Dir(main)
	if result := gitWorktreeTestRun(t, settings, main, "worktree", "add", "../linked"); result.ExitCode != 0 {
		t.Fatal(result.Stderr)
	}
	link, err := os.ReadFile(filepath.Join(root, "linked/.git"))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"a copy":             string(link),
		"the repository":     "gitdir: " + main + "/.git\n",
		"a submodule":        "gitdir: ../main/.git/modules/x\n",
		"no such worktree":   "gitdir: " + main + "/.git/worktrees/none\n",
		"a name with a path": "gitdir: " + main + "/.git/worktrees/..\n",
		"two lines":          string(link) + "gitdir: /\n",
		"nothing":            "",
	} {
		dir := filepath.Join(root, strings.ReplaceAll(name, " ", "-"))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if result := gitWorktreeTestRun(t, settings, dir, "log"); result.ExitCode == 0 {
			t.Errorf("%s opened a repository: %s", name, result.Stdout)
		}
	}
	if result := gitWorktreeTestRun(t, settings, filepath.Join(root, "linked"), "log", "--oneline"); result.ExitCode != 0 {
		t.Fatalf("the linked worktree: %s", result.Stderr)
	}
}

// The git tool links worktrees within the agent's workspace alone, names them by their paths there, and counts their
// files against its cap.
func TestToolWorktreeStaysInTheWorkspace(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	// what the workspace says it holds is what a read of the whole tree finds
	check := func(after string) {
		t.Helper()
		fresh := &harnessWorkspace{root: world.workspace.root}
		if err := fresh.rescanNames("."); err != nil {
			t.Fatal(err)
		}
		if got, want := world.namesOf(&world.workspace.names), world.namesOf(&fresh.names); !slices.Equal(got, want) {
			t.Fatalf("after %s the names hold\n%s\nthe tree\n%s", after, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if held, walked := world.usage(), world.walked(); held != walked {
			t.Fatalf("after %s the total holds %d bytes, the tree %d", after, held, walked)
		}
	}
	world.git("-C", "repo", "init")
	world.write("repo/a.txt", "one\n")
	world.git("-C", "repo", "add", "-A")
	world.git("-C", "repo", "commit", "-m", "first")
	if text, details := world.git("-C", "repo", "worktree", "add", "-b", "feature", "../feature"); details.ExitCode != 0 || !strings.Contains(text, "Preparing worktree (new branch 'feature')") {
		t.Fatalf("add: %d: %s", details.ExitCode, text)
	}
	if data, _, err := world.workspace.ReadFile("feature/a.txt", 100); err != nil || string(data) != "one\n" {
		t.Fatalf("the linked worktree holds %q, %v", data, err)
	}
	check("add")
	world.write("feature/b.txt", "two\n")
	world.git("-C", "feature", "add", "-A")
	if text, details := world.git("-C", "feature", "commit", "-m", "second"); details.ExitCode != 0 {
		t.Fatalf("commit: %s", text)
	}
	check("a commit in it")
	text, details := world.git("-C", "repo", "worktree", "list")
	if lines := strings.Split(strings.TrimSpace(text), "\n"); details.ExitCode != 0 || len(lines) != 2 || !strings.HasPrefix(lines[0], "repo ") || !strings.HasPrefix(lines[1], "feature ") {
		t.Fatalf("list: %q", text)
	}
	if strings.Contains(text, world.workspace.HostPath()) {
		t.Fatal("the answer names the host's directory")
	}
	if text, details := world.git("-C", "repo", "merge", "feature"); details.ExitCode != 0 {
		t.Fatalf("merge: %s", text)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	for _, name := range []string{"../../outside", outside, "../.git/x"} {
		if text, details := world.git("-C", "repo", "worktree", "add", name); details.ExitCode == 0 {
			t.Fatalf("add %s: %s", name, text)
		}
	}
	if _, err := os.Lstat(outside); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("outside the workspace: %v", err)
	}
	if text, details := world.git("-C", "repo", "worktree", "remove", "../feature"); details.ExitCode != 0 {
		t.Fatalf("remove: %s", text)
	}
	if _, err := os.Lstat(filepath.Join(world.workspace.HostPath(), "feature")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the removed worktree: %v", err)
	}
	check("remove")
}
