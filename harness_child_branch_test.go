//go:build !ios_extension && !sidecar_http && !js && !windows && !ios && !android && !sdk_mobile_bind

// A writer can start from a local commit without contacting the remote.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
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
	storeOf := func(string) string { return directory }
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

// A lead whose host has eight cores, and the number of writers counted there.
func harnessTestWriterHost(t *testing.T) (*harnessAgent, func(name string) *harnessAgent, func() int) {
	t.Helper()
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Physical, sample.Logical = 8, 8
	pool := testHarnessHostPool(t, world.clock, &sample).hosts
	world.harness.hosts = pool
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	launch := func(name string) *harnessAgent {
		t.Helper()
		// The clock stands still, so a launch that waits for the host ends here.
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		child, err := world.harness.Launch(ctx, parent.Id(), &HarnessLaunchSpec{Name: name, Model: harnessTestModel})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return child.(*harnessAgent)
	}
	writers := func() int {
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		count := 0
		for lease := range pool.hosts[sample.SidecarId].active {
			if lease.request.work.writer {
				count++
			}
		}
		return count
	}
	return parent, launch, writers
}

// Start a repository in the lead's folder, with one commit.
func harnessTestWriterRepository(t *testing.T, parent *harnessAgent) {
	t.Helper()
	repo := newGitTestToolWorld(t, nil)
	repo.run, repo.workspace = parent.run, parent.workspace
	repo.git("-C", "repo", "init")
	repo.write("repo/main", "first")
	repo.git("add", "-A")
	repo.git("commit", "-m", "initial")
}

// A child whose parent has no clone copies nothing, so children at rest take
// no writer's place from the next launch (§34.8, §35.15).
func TestHarnessWriterWithoutCopy(t *testing.T) {
	parent, launch, writers := harnessTestWriterHost(t)
	for i := range 8 {
		if child := launch(fmt.Sprintf("writer-%d", i)); child.workspace == parent.workspace {
			t.Fatal("a child that writes shares its parent's workspace")
		}
	}
	if count := writers(); count != 0 {
		t.Fatalf("%d children hold a copy of a folder with no repository", count)
	}
	harnessTestWriterRepository(t, parent)
	if child := launch("local"); len(child.branches) != 0 || writers() != 0 {
		t.Fatalf("a repository with no remote gave the child %v and %d copies", child.branches, writers())
	}
}

// With nothing to copy the launch asks the host for no room either, so a lead without a repository starts a child on a
// host that can take no work now. It was refused there, or waited for room that it would not have used.
func TestHarnessWriterWithoutCopyAsksForNoRoom(t *testing.T) {
	parent, launch, writers := harnessTestWriterHost(t)
	pool := parent.harness.hosts
	source := pool.sources[Id{1}]
	source.Allowed = func(context.Context) bool { return false }
	pool.sources[Id{1}], pool.hosts[Id{1}].source = source, source
	if child := launch("writer"); child.workspace == parent.workspace || writers() != 0 {
		t.Fatalf("the child shares its lead's workspace or holds one of %d copies", writers())
	}
}

// The copy of a small repository holds more than the repository, by the name
// of the child's branch. It starts all the same, and holds a writer's place
// until the child closes.
func TestHarnessWriterSmallCopy(t *testing.T) {
	parent, launch, writers := harnessTestWriterHost(t)
	harnessTestWriterRepository(t, parent)
	files, closeFiles, err := newGitWorkspaceFileSystem(parent.workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	repo, err := OpenGitRepository(t.Context(), &GitOpenArgs{FileSystem: files})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetRemote("ur://network/id:" + NewId().String()); err != nil {
		t.Fatal(err)
	}
	child := launch("branch")
	if len(child.branches) != 1 || writers() != 1 {
		t.Fatalf("a clone gave the child %v and %d copies", child.branches, writers())
	}
	child.Close()
	if count := writers(); count != 0 {
		t.Fatalf("%d copies outlived their child", count)
	}
}

// A launch whose writer waits for room on the host gives its keys up, for a
// later call of its lead may be what makes the room. The copy waits for the
// calls that touch the lead's files by then, holding no room meanwhile, and the
// writer has the marks its lead got during the wait (DUE-23, K-97).
func TestHarnessWriterWaitGivesKeysUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(time.Minute))
	defer cancel()
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	sample := testHarnessHostSample(world.clock, Id{1})
	room := sample.Volumes[0].Free
	sample.Volumes[0].Free = 0
	pool := testHarnessHostPool(t, world.clock, &sample).hosts
	world.harness.hosts = pool
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	harnessTestWriterRepository(t, parent)
	queue := &parent.workspaceRef.keyQueue
	reserve := func(tool, args string) *harnessKeyClaim {
		return queue.reserveCall(parent.id, harnessCallKeys(&harnessTestTool{name: tool}, []byte(args)), tool)
	}
	launching := reserve(HarnessToolAgentLaunch, `{"name":"writer"}`)
	waiting := reserve(HarnessToolAgentWait, `{"agent":"first"}`)
	type launch struct {
		child HarnessAgent
		err   error
	}
	launched := make(chan launch, 1)
	go func() {
		child, err := world.harness.Launch(harnessKeyClaimContext(ctx, launching), parent.Id(), &HarnessLaunchSpec{Name: "writer", Model: harnessTestModel})
		queue.release(launching)
		launched <- launch{child: child, err: err}
	}()
	if err := waiting.acquire(ctx, parent); err != nil {
		t.Fatalf("a call behind a launch that waits for its host: %v", err)
	}
	queue.release(waiting)
	merging := reserve(HarnessToolGit, `{"args":["-C","repo","merge","origin/ur/first"]}`)
	if err := merging.acquire(ctx, parent); err != nil {
		t.Fatal(err)
	}
	if err := parent.run.Mark(ctx, HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	sample.Volumes[0].Free = room
	if _, err := pool.refresh(ctx, pool.sources[sample.SidecarId], false); err != nil {
		t.Fatal(err)
	}
	for claimed := false; !claimed; {
		select {
		default:
			runtime.Gosched()
			queue.stateLock.Lock()
			claimed = launching.later != nil && slices.Equal(launching.later.earlier, []*harnessKeyClaim{merging})
			queue.stateLock.Unlock()
		case ended := <-launched:
			t.Fatalf("the writer was launched while the lead's files were written: %v", ended.err)
		case <-ctx.Done():
			t.Fatal("the launch never asked for the lead's files again")
		}
	}
	pool.stateLock.Lock()
	leases := len(pool.hosts[sample.SidecarId].active)
	pool.stateLock.Unlock()
	if leases != 0 {
		t.Fatalf("the launch holds %d leases while it waits for the merge", leases)
	}
	queue.release(merging)
	ended := <-launched
	if ended.err != nil {
		t.Fatal(ended.err)
	}
	if marks, err := ended.child.(*harnessAgent).run.Marks(); err != nil || marks&HarnessMarkPrivate == 0 {
		t.Fatalf("the writer's marks are %v, %v", marks, err)
	}
	queue.stateLock.Lock()
	defer queue.stateLock.Unlock()
	if len(queue.active) != 0 {
		t.Fatalf("%d calls still hold keys", len(queue.active))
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

// The files of an agents' image, which no test here opens.
type harnessTestImageFiles struct{ harnessContainerFiles }

// In the agents' image a writing child works on the container's own files, and an attempt in the clone its parent made
// for it: neither copies a tree, and neither needs the host directory an enclave's workspace does not have.
func TestHarnessEnclaveChildCopiesNoTree(t *testing.T) {
	_, parent := harnessTestWriterParent(t)
	image := &harnessWorkspace{container: harnessTestImageFiles{}}
	for _, test := range []struct {
		name   string
		parent *harnessAgent
		spec   *HarnessAgentSpec
	}{
		{name: "writer", parent: &harnessAgent{workspace: image, run: parent.run, workspaceRef: &harnessWorkspaceRef{workspace: image, owners: 1}}, spec: &HarnessAgentSpec{}},
		{name: "attempt", parent: parent, spec: &HarnessAgentSpec{attemptDir: "/tmp/ur-attempt-1"}},
	} {
		child := newGitTestToolWorld(t, nil)
		writer := &harnessAgent{workspace: child.workspace, run: child.run, spec: test.spec}
		if err := writer.admitParentBranches(t.Context(), test.parent); err != nil || len(writer.branches) != 0 {
			t.Fatalf("%s: copied %v, %v", test.name, writer.branches, err)
		}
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
	if agent.mergedTips[branch] != tip.String() {
		t.Fatalf("the merged tips are %v", agent.mergedTips)
	}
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

// DUE-23. The merge that brings a finished writer's work into its parent's branch frees the writer's copy once the merged
// files are checked, with nothing else asked of the parent.
func TestHarnessWriterMergeFreesTheCopy(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "writer", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	child := launched.(*harnessAgent)
	harnessTestWriterRepository(t, parent)
	files, closeFiles, err := newGitWorkspaceFileSystem(parent.workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	settings := DefaultGitSettings()
	repo, err := OpenGitRepository(t.Context(), &GitOpenArgs{FileSystem: files, Settings: settings})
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
	branch := harnessChildBranch{directory: "repo", name: harnessChildBranchName(parent.run.Id(), child.run.Id()), remote: remote}
	child.branches = []harnessChildBranch{branch}
	child.stateLock.Lock()
	child.lastBranches = []harnessChildReport{{Directory: "repo", Status: "pushed"}}
	child.stateLock.Unlock()
	parent.childTips = map[harnessChildBranch]string{branch: tip.String()}
	// the parent reads the check's result in a turn of its own
	router.script(harnessTextCall("The page is merged."))
	parent.checkChildMerge(t.Context(), "merge", "repo", files, settings, nil)
	parent.jobs.workers.Wait()
	if _, err := os.Stat(child.workspace.hostPath); !child.isClosed() || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the merged writer is closed %t, and its copy: %v", child.isClosed(), err)
	}
	if err := parent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A child's next turn pushes its branch again. Where that turn changed
// nothing, the tip is the one the parent has merged, and it leaves nothing to
// merge. A tip of new work does.
func TestHarnessWriterMergedTipPushedAgain(t *testing.T) {
	_, parent := testHarnessJobWorld(t, &harnessTestTool{name: "local_check"}, 1)
	git := newGitTestToolWorld(t, nil)
	git.workspace = parent.workspace
	git.git("-C", "repo", "init")
	git.write("repo/a.txt", "one")
	git.git("add", "-A")
	git.git("commit", "-m", "base")
	files, closeFiles, err := newGitWorkspaceFileSystem(parent.workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	refs := newGitRefs(files, DefaultGitSettings())
	merged, err := refs.ResolveHead()
	if err != nil || merged == nil {
		t.Fatalf("tip %v: %v", merged, err)
	}
	git.write("repo/a.txt", "two")
	git.git("commit", "-a", "-m", "more")
	more, err := refs.ResolveHead()
	if err != nil || more == nil || *more == *merged {
		t.Fatalf("tip %v: %v", more, err)
	}
	branch := harnessChildBranch{directory: "repo", name: harnessChildBranchName(parent.run.Id(), NewId()), remote: "ur://network/id:" + NewId().String()}
	child := &harnessAgent{workspace: parent.workspace, parent: parent}
	parent.mergedTips = map[harnessChildBranch]string{branch: merged.String()}
	for _, sample := range []struct {
		tip   EvsGitOid
		waits int
	}{{tip: *merged}, {tip: *more, waits: 1}} {
		if err := refs.Set(GitRemotePrefix+branch.name, sample.tip); err != nil {
			t.Fatal(err)
		}
		if err := child.trackPublishedBranch(branch); err != nil {
			t.Fatal(err)
		}
		if waits := parent.publishedChildren("repo"); len(waits) != sample.waits {
			t.Fatalf("after a push of %s the parent has %v to merge", sample.tip.String(), waits)
		}
	}
}
