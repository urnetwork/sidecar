//go:build !ios_extension && !sidecar_http && !js && !windows && !ios && !android && !sdk_mobile_bind

// A writer can start from a local commit without contacting the remote.

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Give the bundled git a remote but refuse every attempt to use it.
func harnessTestWriterParent(t *testing.T) (*gitTestToolWorld, *harnessAgent) {
	t.Helper()
	world := newGitTestToolWorld(t, nil)
	world.git("-C", "repo", "init")
	world.write("repo/src/main", "first")
	world.write("repo/docs/other", "hidden")
	world.git("add", "-A")
	world.git("commit", "-m", "initial")
	world.write("repo/src/main", "unpushed")
	world.git("commit", "-a", "-m", "second")
	files, closeFiles, err := newGitWorkspaceFileSystem(world.workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	repo, err := OpenGitRepository(context.Background(), &GitOpenArgs{FileSystem: files})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetRemote("ur://network/id:" + NewId().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.SetSparse(context.Background(), "src"); err != nil {
		t.Fatal(err)
	}
	if err := gitMarkUntrusted(files); err != nil {
		t.Fatal(err)
	}
	world.write("repo/src/main", "uncommitted")
	world.write("repo/src/private", "untracked")
	return world, &harnessAgent{workspace: world.workspace, run: world.run, workspaceRef: &harnessWorkspaceRef{workspace: world.workspace, owners: 1}}
}

// Copy HEAD and its history while keeping changes on both sides isolated.
func TestHarnessWriterBranch(t *testing.T) {
	world, parent := harnessTestWriterParent(t)
	child := newGitTestToolWorld(t, nil)
	writer := &harnessAgent{workspace: child.workspace, run: child.run}
	if err := writer.copyParentBranches(context.Background(), parent); err != nil {
		t.Fatal(err)
	}
	if len(writer.branches) != 1 || !writer.run.Tainted() {
		t.Fatalf("child branches %v, tainted %v", writer.branches, writer.run.Tainted())
	}
	branch := writer.branches[0]
	if _, owned := EvsOwnedRefOwner([]byte(branch.name)); owned || branch.name != harnessChildBranchName(parent.run.Id(), child.run.Id()) || branch.directory != "repo" {
		t.Fatalf("child branch %v", branch)
	}
	if data, _, err := child.workspace.ReadFile("repo/src/main", 100); err != nil || string(data) != "unpushed" {
		t.Fatalf("child read %q: %v", data, err)
	}
	for _, name := range []string{"repo/src/private", "repo/docs/other"} {
		if _, _, err := child.workspace.ReadFile(name, 100); err == nil {
			t.Fatalf("unexpected child file %s", name)
		}
	}
	// The tool still checks the remote's listing even for a local log.
	if log, details := child.git("log", "--oneline"); details.ExitCode == 0 || !strings.Contains(log, errGitToolRepoUnlisted.Error()) {
		t.Fatalf("child bypassed the remote check: %s", log)
	}
	log := GitRun(t.Context(), &GitRunArgs{FileSystem: child.fileSystem("repo"), Args: []string{"log", "--oneline"}})
	if log.ExitCode != 0 || !strings.Contains(log.Stdout, "initial") || !strings.Contains(log.Stdout, "second") {
		t.Fatalf("local history %s: %s", log.Stdout, log.Stderr)
	}
	child.write("repo/src/main", "child")
	if data, _, err := world.workspace.ReadFile("repo/src/main", 100); err != nil || string(data) != "uncommitted" {
		t.Fatalf("parent read %q: %v", data, err)
	}
}

// JJ-11's child row: a child of a parent that borrows the device's store borrows it too, under the parent's roots, and
// copies only the work no push carried; what it borrows stays readable once the parent is gone and the store pruned.
func TestHarnessWriterBranchBorrowsStore(t *testing.T) {
	ctx := t.Context()
	world, parent := harnessTestWriterParent(t)
	child := newGitTestToolWorld(t, nil)
	directory := filepath.Join(t.TempDir(), "store.git")
	storeOf := func(remote *GitRemoteUrl) string { return directory }
	world.run.harness, child.run.harness = &Harness{gitStoreOf: storeOf}, &Harness{gitStoreOf: storeOf}
	clock := &gitStoreTestClock{now: time.Now()}
	settings := DefaultGitSettings()
	settings.Clock = clock
	repo, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: world.fileSystem("repo"), Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.borrowFrom(directory, filepath.Join(world.workspace.HostPath(), "repo"), true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	head, err := repo.refs.ResolveHead()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := repo.objects.ReadCommit(ctx, *head)
	if err != nil {
		t.Fatal(err)
	}
	pushed := commit.ParentOids[0]
	if err := repo.refs.Set("refs/remotes/origin/main", pushed); err != nil {
		t.Fatal(err)
	}
	if err := repo.settle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := repo.Close(); err != nil {
		t.Fatal(err)
	}
	looseOids := func(fileSystem GitFileSystem) []EvsGitOid {
		t.Helper()
		loose, err := gitLooseObjects(fileSystem)
		if err != nil {
			t.Fatal(err)
		}
		oids := []EvsGitOid{}
		for _, object := range loose {
			oids = append(oids, object.oid)
		}
		return oids
	}
	unpushed := looseOids(world.fileSystem("repo"))
	if len(unpushed) == 0 || slices.Contains(unpushed, pushed) || !slices.Contains(unpushed, *head) {
		t.Fatalf("the parent keeps %v, its pushed commit %s, its own %s", unpushed, pushed, head)
	}

	writer := &harnessAgent{workspace: child.workspace, run: child.run}
	if err := writer.copyParentBranches(ctx, parent); err != nil {
		t.Fatal(err)
	}
	if len(writer.branches) != 1 || !writer.run.Tainted() || !gitWorktreeUntrusted(child.fileSystem("repo")) {
		t.Fatalf("child branches %v, tainted %v", writer.branches, writer.run.Tainted())
	}
	if data, _, err := child.workspace.ReadFile("repo/src/main", 100); err != nil || string(data) != "unpushed" {
		t.Fatalf("child read %q: %v", data, err)
	}
	for _, oid := range looseOids(child.fileSystem("repo")) {
		if !slices.Contains(unpushed, oid) {
			t.Fatalf("the child copied %s, which the store holds", oid)
		}
	}
	if err := world.workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	clock.now = clock.now.Add(settings.StorePruneAge + time.Hour)
	if result, err := gitStoreTestOpen(t, directory, settings).upkeep(ctx, &gitStoreUpkeepArgs{prune: true, now: true}); err != nil || result.ForgottenCount != 1 || result.PrunedCount != 0 {
		t.Fatalf("the upkeep once the parent is gone: %+v, %v", result, err)
	}
	host := filepath.Join(child.workspace.HostPath(), "repo")
	gitStock(t, host, "fsck", "--full", "--strict", "--no-dangling")
	if count := strings.TrimSpace(gitStock(t, host, "rev-list", "--count", "HEAD")); count != "2" {
		t.Fatalf("the child's history is %s commits", count)
	}
	view, err := openGitView(child.fileSystem("repo"), settings, storeOf)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	if _, err := view.objects.ReadCommit(ctx, pushed); err != nil {
		t.Fatalf("the Harness's view of the child: %v", err)
	}
}

// A writer that runs out of space cannot fall back to sharing a parent's writes.
func TestHarnessWriterBranchCap(t *testing.T) {
	_, parent := harnessTestWriterParent(t)
	child := newGitTestToolWorld(t, nil)
	child.workspace.capByteCount = 1
	writer := &harnessAgent{workspace: child.workspace, run: child.run}
	err := writer.copyParentBranches(context.Background(), parent)
	if !errors.Is(err, ErrGitWorkspaceFull) || len(writer.branches) != 0 || parent.workspaceRef.owners != 1 {
		t.Fatalf("copy rejected with %v, writer %v, parent owners %d", err, writer.branches, parent.workspaceRef.owners)
	}
}

// A later edit in the workspace must not turn a broken merge into a pass.
// Schedule exactly one job even when the next commit still contains the tip.
func TestHarnessWriterMergeChecksUseCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	world, agent := testHarnessJobWorld(t, &harnessTestTool{name: "local_check"}, 1)
	git := newGitTestToolWorld(t, nil)
	git.workspace = agent.workspace
	git.git("-C", "repo", "init")
	git.write("repo/main.go", "package main\n")
	git.git("add", "-A")
	git.git("commit", "-m", "base")
	git.write("repo/main.go", "package main\nfunc (")
	git.git("commit", "-a", "-m", "merge")
	files, closeFiles, err := newGitWorkspaceFileSystem(agent.workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	settings := DefaultGitSettings()
	repo, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: files, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	remote := "ur://network/id:" + NewId().String()
	if err := repo.SetRemote(remote); err != nil {
		t.Fatal(err)
	}
	tip, err := repo.refs.ResolveHead()
	if err != nil || tip == nil {
		t.Fatalf("tip %v: %v", tip, err)
	}
	branch := harnessChildBranch{directory: "repo", name: harnessChildBranchName(agent.run.Id(), NewId()), remote: remote}
	agent.childTips = map[harnessChildBranch]string{branch: tip.String()}
	git.write("repo/main.go", "package main\nfunc fixed() {}\n")
	agent.checkChildMerge(ctx, "merge", "repo", files, settings, nil)
	agent.checkChildMerge(ctx, "next", "repo", files, settings, nil)
	select {
	case request := <-world.router.called:
		notice := request.Messages[len(request.Messages)-1].Text()
		if !strings.Contains(notice, "Merge check failed") || !strings.Contains(notice, "main.go") || !strings.Contains(notice, tip.String()) {
			t.Fatalf("wrong merge result: %s", notice)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	agent.jobs.stateLock.Lock()
	defer agent.jobs.stateLock.Unlock()
	if len(agent.jobs.idJobs) != 1 {
		t.Fatalf("merge jobs %d", len(agent.jobs.idJobs))
	}
}
