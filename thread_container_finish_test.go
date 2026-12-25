//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-16's Finish of a branch an enclave holds (DESIGN-COMPUTE §36.12): the enclave pushes the reviewed branch under
// its own client, and the person's device merges and publishes it under theirs.
package sidecar_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A repository in EVS, the person's device, and an enclave whose agent works on a branch of its clone.
type threadContainerFinishWorld struct {
	world   *evsgit.World
	writer  *evsgit.Device
	person  *evsgit.Device
	enclave *evsgit.Device
	source  string
	work    string
	threads *sidecar.ContainerThreadsForTest
	access  *sidecar.GitEvsArgs
	// refuses the origin a container names
	refuses error
	named   []string
	// runs before the enclave's push
	beforePush func()
	// the enclave's push fails
	noPush bool
}

// That world, the repository cloned into the enclave.
func newThreadContainerFinishWorld(t *testing.T) *threadContainerFinishWorld {
	t.Helper()
	world, writer, person := newGitWorld(t)
	self := &threadContainerFinishWorld{world: world, writer: writer, person: person, source: writer.Clone()}
	writer.Commit(self.source, "first", map[string]*string{"README.md": evsgit.Text("original\n")})
	if out, ok := writer.Push(self.source, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	self.access = &sidecar.GitEvsArgs{Evs: person.Client, Taint: func(context.Context) error { return nil }}
	self.contain(t, "build1", nil)
	return self
}

// Another enclave of the person's with a clone of the same repository.
func (self *threadContainerFinishWorld) beside(t *testing.T, name string) *threadContainerFinishWorld {
	t.Helper()
	other := &threadContainerFinishWorld{world: self.world, writer: self.writer, person: self.person, source: self.source, access: self.access}
	other.contain(t, name, self.threads)
	return other
}

// Clones the repository into the container of the enclave called name, which files its threads beside another's.
func (self *threadContainerFinishWorld) contain(t *testing.T, name string, beside *sidecar.ContainerThreadsForTest) {
	t.Helper()
	self.enclave = self.world.Device(name, nil)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self.work = filepath.Join(root, "workspace")
	if err := os.Mkdir(self.work, 0o755); err != nil {
		t.Fatal(err)
	}
	files, closeFiles, err := sidecar.NewGitOsFileSystem(self.work, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	trusting := func(context.Context) error { return nil }
	if _, _, err := sidecar.GitClone(t.Context(), &sidecar.GitCloneArgs{Url: gitWorldUrl(self.world), FileSystem: files, Branch: "main",
		Evs: &sidecar.GitEvsArgs{Evs: self.enclave.Client, Taint: trusting}}); err != nil {
		t.Fatal(err)
	}
	self.threads = sidecar.NewContainerThreadsForTest(root, name, beside, func(ctx context.Context, directory string, args []string) (*sidecar.GitResult, error) {
		if args[0] == "push" && self.beforePush != nil {
			self.beforePush()
		}
		if args[0] == "push" && self.noPush {
			return &sidecar.GitResult{ExitCode: 1, Stderr: "the remote hung up"}, nil
		}
		files, closeFiles, err := sidecar.NewGitOsFileSystem(filepath.Join(root, directory), nil)
		if err != nil {
			return nil, err
		}
		defer closeFiles()
		return sidecar.GitRun(ctx, &sidecar.GitRunArgs{FileSystem: files, Dir: directory, Args: args, RunTainted: true,
			Committer: &sidecar.GitCommitter{ClientId: self.enclave.ClientId, Name: "agent"},
			Connect: func(context.Context, *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
				return &sidecar.GitEvsArgs{Evs: self.enclave.Client, Taint: trusting}, nil
			}}), nil
	})
}

// The agent's own Git in the container.
func (self *threadContainerFinishWorld) git(t *testing.T, args ...string) string {
	t.Helper()
	files, closeFiles, err := sidecar.NewGitOsFileSystem(self.work, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	result := sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{FileSystem: files, Dir: "/workspace", Args: args, RunTainted: true,
		Committer: &sidecar.GitCommitter{ClientId: self.enclave.ClientId, Name: "agent"}})
	if result.ExitCode != 0 {
		t.Fatalf("git %s: %s", strings.Join(args, " "), result.Stderr)
	}
	return result.Stdout
}

// Writes a file into the enclave's checkout.
func (self *threadContainerFinishWorld) write(t *testing.T, name string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(self.work, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The agent's branch fix-cache with one commit of its own.
func (self *threadContainerFinishWorld) branch(t *testing.T) {
	t.Helper()
	self.git(t, "switch", "-c", "fix-cache")
	self.write(t, "cache.json", "{\"fixed\":true}\n")
	self.git(t, "add", "cache.json")
	self.git(t, "commit", "-m", "fix the cache")
}

// The person's device's runner, the addresses it was named kept.
func (self *threadContainerFinishWorld) runner() sidecar.ThreadFinishRunner {
	return self.threads.Runner(self.access, self.person.ClientId, func(address string) error {
		self.named = append(self.named, address)
		return self.refuses
	})
}

// Previews, prepares and checks a Finish of version.
func (self *threadContainerFinishWorld) ready(t *testing.T, version *sidecar.ThreadVersion) (sidecar.ThreadFinishRunner, *sidecar.ThreadFinishStep) {
	t.Helper()
	runner := self.runner()
	step, err := runner.Inspect(t.Context(), version, sidecar.ThreadFinishMerge)
	if err != nil {
		t.Fatal(err)
	}
	if step.Destination != gitWorldUrl(self.world) || step.Repository != "/workspace" || step.Where != "the agents' container of build1" || step.Target != "main" ||
		step.Tip != version.Thread.Where.Oid.String() {
		t.Fatalf("the step %+v", step)
	}
	if err := runner.Prepare(t.Context(), *step, nil); err != nil {
		t.Fatal(err)
	}
	if failed, err := runner.Check(t.Context(), *step); err != nil || failed != 0 {
		t.Fatalf("the check: %d, %v", failed, err)
	}
	return runner, step
}

// What main holds of name in a fresh clone of the person's, and how often its history told of untrusted data.
func (self *threadContainerFinishWorld) merged(t *testing.T, name string) (string, bool, int) {
	t.Helper()
	_, _, received, recorder := gitWorldClone(t, self.world, self.person, "main", "")
	content, err := os.ReadFile(filepath.Join(received, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(content), err == nil, recorder.calls
}

// The enclave pushes the branch and the person's device merges it, marked untrusted as the branch is. The container
// then knows of the merge, and a branch it doesn't know merged is not filed again.
func TestThreadContainerFinishMergesTheBranch(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	world.git(t, "branch", "same-work")
	filed, same := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache"), world.threads.File(t, sidecar.ThreadWhatUnpushed, "same-work")
	if filed == nil || same == nil {
		t.Fatal("the scan did not find the branches")
	}
	runner, step := world.ready(t, filed.Version)
	if len(step.Commit) != 0 || step.Content != "" {
		t.Errorf("a branch with nothing uncommitted commits %v", step.Commit)
	}
	evidence, err := runner.Publish(t.Context(), *step, nil)
	if err != nil || !evidence.Merged {
		t.Fatalf("publish: %+v, %v", evidence, err)
	}
	if content, held, untrusted := world.merged(t, "cache.json"); !held || content != "{\"fixed\":true}\n" || untrusted == 0 {
		t.Errorf("main holds %q (%t), told untrusted %d times", content, held, untrusted)
	}
	repository, _, _, _ := gitWorldClone(t, world.world, world.person, "main", "")
	commit, err := repository.Objects().ReadCommit(t.Context(), *evidence.Commit)
	if err != nil || len(commit.ParentOids) != 2 || commit.ParentOids[0].String() != step.Base || commit.ParentOids[1].String() != step.Tip ||
		commit.Commit == nil || !strings.Contains(string(commit.Commit.Committer), world.person.ClientId.String()) {
		t.Errorf("the merge %+v, %v", commit, err)
	}
	branch, _, _, _ := gitWorldClone(t, world.world, world.person, "fix-cache", "")
	tip, err := branch.Objects().ReadCommit(t.Context(), *filed.Version.Thread.Where.Oid)
	if err != nil || tip.Commit == nil || !strings.Contains(string(tip.Commit.Committer), world.enclave.ClientId.String()) {
		t.Errorf("the pushed branch's commit %+v, %v", tip, err)
	}
	if open := world.threads.Open(t); len(open) != 2 {
		t.Errorf("before the person's thread is finished, %d are open", len(open))
	}

	world.threads.Finished(t, filed.Version, *evidence.Commit)
	world.threads.Settle(t, runner, filed.Version)
	if again := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache"); again != nil {
		t.Errorf("the scan finds the merged branch again: %+v", again.Version.Thread)
	}
	if open := world.threads.Open(t); len(open) != 0 {
		t.Errorf("the other branch the merge holds is still open: %+v", open[0].Thread)
	}
	// a container whose refs never learned of the push and the merge
	gitStock(t, world.work, "update-ref", "-d", "refs/remotes/origin/fix-cache")
	gitStock(t, world.work, "update-ref", "refs/remotes/origin/main", step.Base)
	if again := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache"); again == nil || !again.KeptFinished || again.Opened || again.Version.Thread.Id != filed.Version.Thread.Id {
		t.Errorf("the finished branch was filed again: %+v", again)
	}
	world.write(t, "cache.json", "{\"fixed\":\"again\"}\n")
	world.git(t, "add", "cache.json")
	world.git(t, "commit", "-m", "one more fix")
	if next := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache"); next == nil || !next.Opened {
		t.Errorf("new work on the finished branch was not filed: %+v", next)
	}
}

// Finish all of three branches of one container's repository under one approval: each merge is made on the one before it,
// and a branch the merge before it took along is finished by that merge. Every branch after the first used to stop there
// and ask to be reviewed again (QD-2162, DESIGN-COMPUTE §36.12).
func TestThreadContainerFinishAllOfOneRepository(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	world.git(t, "branch", "same-work")
	world.git(t, "switch", "main")
	world.git(t, "switch", "-c", "add-notes")
	world.write(t, "notes.txt", "water the plants\n")
	world.git(t, "add", "notes.txt")
	world.git(t, "commit", "-m", "add the notes")
	filed := map[string]*sidecar.ThreadVersion{}
	for _, name := range []string{"fix-cache", "add-notes", "same-work"} {
		filed[name] = world.threads.File(t, sidecar.ThreadWhatUnpushed, name).Version
	}
	sheet, err := world.threads.FinishAll(t, world.runner)
	if err != nil {
		t.Fatalf("finish all: %v", err)
	}
	items := sheet.Plan.Items
	if len(items) != 3 || items[0].After != "" || items[1].After != items[0].Thread || items[2].After != items[1].Thread || items[0].Base != items[2].Base {
		t.Fatalf("the plan %+v", items)
	}
	for name, want := range map[string]string{"cache.json": "{\"fixed\":true}\n", "notes.txt": "water the plants\n"} {
		if content, _, _ := world.merged(t, name); content != want {
			t.Errorf("main's %s is %q", name, content)
		}
	}
	merges := map[string]bool{}
	for name, version := range filed {
		now := world.threads.Now(t, version)
		if now.State != sidecar.ThreadStateFinished || now.Close == nil || !strings.HasPrefix(now.Close.Text, "Merged ") {
			t.Fatalf("%s is left %+v", name, now)
		}
		merges[now.Close.Text] = true
	}
	// one of the two branches with the same commit had nothing left to merge
	if len(merges) != 2 {
		t.Errorf("three branches with two commits were merged as %v", merges)
	}
	if open := world.threads.Open(t); len(open) != 0 {
		t.Errorf("%d are open after all were merged: %+v", len(open), open[0].Thread)
	}
}

// Requires that each of versions is finished by its own merge, that main holds the files of want, and that nothing is
// left open.
func (self *threadContainerFinishWorld) requireAllMerged(t *testing.T, versions []*sidecar.ThreadVersion, want map[string]string) {
	t.Helper()
	merges := map[string]bool{}
	for _, version := range versions {
		now := self.threads.Now(t, version)
		if now.State != sidecar.ThreadStateFinished || now.Close == nil || !strings.HasPrefix(now.Close.Text, "Merged ") || merges[now.Close.Text] {
			t.Errorf("%s is left %+v", now.Title, now)
			continue
		}
		merges[now.Close.Text] = true
	}
	for name, content := range want {
		if held, _, _ := self.merged(t, name); held != content {
			t.Errorf("main's %s is %q", name, held)
		}
	}
	if open := self.threads.Open(t); len(open) != 0 {
		t.Errorf("%d are open after all were merged: %+v", len(open), open[0].Thread)
	}
}

// Finish all of a branch whose checkout has uncommitted files too, which are two threads: the commits are merged, then the
// files the sheet named are committed on them and merged as well, whichever was filed first. The second used to stop, as
// the first one's push had changed what the enclave said of the files (QD-2162, DESIGN-COMPUTE §36.12).
func TestThreadContainerFinishAllOfABranchAndItsFiles(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	world.write(t, "notes.txt", "added by nobody yet\n")
	files := world.threads.File(t, sidecar.ThreadWhatUncommitted, "fix-cache")
	commits := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache")
	if files == nil || commits == nil {
		t.Fatalf("the scan found the files %+v and the commits %+v", files, commits)
	}
	sheet, err := world.threads.FinishAll(t, world.runner)
	if err != nil {
		t.Fatalf("finish all: %v", err)
	}
	items := sheet.Plan.Items
	if len(items) != 2 || len(items[0].Commit) != 0 || !slices.Equal(items[1].Commit, []string{"notes.txt"}) || items[1].After != items[0].Thread {
		t.Fatalf("the plan %+v", items)
	}
	world.requireAllMerged(t, []*sidecar.ThreadVersion{commits.Version, files.Version},
		map[string]string{"cache.json": "{\"fixed\":true}\n", "notes.txt": "added by nobody yet\n"})
	if status := world.git(t, "status", "--short"); strings.TrimSpace(status) != "" {
		t.Errorf("the container still has %q uncommitted", status)
	}
}

// Finish all of what two enclaves of the person's hold of one repository in EVS: the second one's branch is merged on the
// first one's merge. Each enclave has its own clone at the same path, and the second branch used to stop and ask to be
// reviewed again.
func TestThreadContainerFinishAllOfTwoEnclaves(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	other := world.beside(t, "build2")
	world.branch(t)
	other.git(t, "switch", "-c", "add-notes")
	other.write(t, "notes.txt", "water the plants\n")
	other.git(t, "add", "notes.txt")
	other.git(t, "commit", "-m", "add the notes")
	first, second := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache"), other.threads.File(t, sidecar.ThreadWhatUnpushed, "add-notes")
	if first == nil || second == nil {
		t.Fatalf("the scans found %+v and %+v", first, second)
	}
	all := &sidecar.ContainerFinishForTest{Repository: "/workspace", Enclaves: map[*sidecar.ContainerThreadsForTest]func() sidecar.ThreadFinishRunner{
		world.threads: world.runner, other.threads: other.runner}}
	sheet, err := all.Finish(t)
	if err != nil {
		t.Fatalf("finish all: %v", err)
	}
	items := sheet.Plan.Items
	if len(items) != 2 || items[1].After != items[0].Thread || items[0].Where == items[1].Where || items[0].Base != items[1].Base {
		t.Fatalf("the plan %+v", items)
	}
	world.requireAllMerged(t, []*sidecar.ThreadVersion{first.Version, second.Version},
		map[string]string{"cache.json": "{\"fixed\":true}\n", "notes.txt": "water the plants\n"})
}

// Finish all of the whole list, with what a run on the person's own device saved and what an enclave holds of the same
// repository. The saved branch is merged first though it was filed last: an enclave's merge marks main untrusted, and a
// saved branch is merged into no such main. The two used to be merged side by side, and one of them stopped.
func TestThreadContainerFinishAllTakesASavedRunFirst(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	// a merge on main, which says how work is finished here
	world.writer.MustGit(world.source, "switch", "-q", "-c", "earlier")
	world.writer.Commit(world.source, "earlier work", map[string]*string{"earlier.txt": evsgit.Text("done\n")})
	world.writer.MustGit(world.source, "switch", "-q", "-")
	world.writer.MustGit(world.source, "merge", "-q", "--no-ff", "--no-edit", "earlier")
	if out, ok := world.writer.Push(world.source, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	world.branch(t)
	held := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache")
	if held == nil {
		t.Fatal("the scan did not find the branch")
	}
	workspace, _, folder, _ := gitWorldClone(t, world.world, world.person, "main", "")
	if err := os.WriteFile(filepath.Join(folder, "README.md"), []byte("saved edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := world.threads.Saved(t, workspace, world.person.ClientId)
	all := &sidecar.ContainerFinishForTest{Enclaves: map[*sidecar.ContainerThreadsForTest]func() sidecar.ThreadFinishRunner{world.threads: world.runner},
		Saved: func() sidecar.ThreadFinishRunner {
			return world.threads.SavedRunner(world.access, world.person.ClientId)
		}}
	sheet, err := all.Finish(t)
	if err != nil {
		t.Fatalf("finish all: %v", err)
	}
	items := sheet.Plan.Items
	if len(items) != 2 || items[0].Branch != saved.Thread.Where.Branch || items[1].Branch != "fix-cache" || items[1].After != items[0].Thread {
		t.Fatalf("the plan %+v", items)
	}
	world.requireAllMerged(t, []*sidecar.ThreadVersion{saved, held.Version},
		map[string]string{"README.md": "saved edit\n", "cache.json": "{\"fixed\":true}\n", "earlier.txt": "done\n"})
}

// A branch that conflicts with the merge before it stays open to be looked at again, and that merge stands.
func TestThreadContainerFinishAllStopsAtAConflict(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	world.git(t, "switch", "main")
	world.git(t, "switch", "-c", "other-cache")
	world.write(t, "cache.json", "{\"fixed\":\"otherwise\"}\n")
	world.git(t, "add", "cache.json")
	world.git(t, "commit", "-m", "fix the cache otherwise")
	filed := map[string]*sidecar.ThreadVersion{}
	for _, name := range []string{"fix-cache", "other-cache"} {
		filed[name] = world.threads.File(t, sidecar.ThreadWhatUnpushed, name).Version
	}
	sheet, err := world.threads.FinishAll(t, world.runner)
	if err == nil {
		t.Fatal("two branches that conflict were both merged")
	}
	first, second := world.threads.Now(t, filed[sheet.Plan.Items[0].Branch]), world.threads.Now(t, filed[sheet.Plan.Items[1].Branch])
	if first.State != sidecar.ThreadStateFinished || second.State != sidecar.ThreadStateOpen || second.Close != nil {
		t.Errorf("the first is left %+v, the second %+v", first, second)
	}
	want := map[string]string{"fix-cache": "{\"fixed\":true}\n", "other-cache": "{\"fixed\":\"otherwise\"}\n"}[sheet.Plan.Items[0].Branch]
	if content, _, _ := world.merged(t, "cache.json"); content != want {
		t.Errorf("main's cache.json is %q", content)
	}
}

// The sheet names each uncommitted file, the enclave commits exactly those under its own client, and the merge holds
// them.
func TestThreadContainerFinishCommitsWhatThePersonSaw(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	world.write(t, "cache.json", "{\"fixed\":\"twice\"}\n")
	world.write(t, "notes.txt", "added by nobody yet\n")
	filed := world.threads.File(t, sidecar.ThreadWhatUncommitted, "fix-cache")
	if filed == nil {
		t.Fatal("the scan did not find the uncommitted work")
	}
	runner, step := world.ready(t, filed.Version)
	if len(step.Commit) != 2 || step.Content == "" {
		t.Fatalf("the sheet commits %v, content %q", step.Commit, step.Content)
	}
	evidence, err := runner.Publish(t.Context(), *step, nil)
	if err != nil || !evidence.Merged {
		t.Fatalf("publish: %+v, %v", evidence, err)
	}
	for name, want := range map[string]string{"cache.json": "{\"fixed\":\"twice\"}\n", "notes.txt": "added by nobody yet\n"} {
		if content, _, _ := world.merged(t, name); content != want {
			t.Errorf("main's %s is %q", name, content)
		}
	}
	if status := world.git(t, "status", "--short"); strings.TrimSpace(status) != "" {
		t.Errorf("the container still has %q uncommitted", status)
	}
}

// The enclave commits the work and its push fails. The work is no longer what its thread says, so the enclave reads it
// again, and the person finishes the branch as it is now.
func TestThreadContainerFinishAfterAStoppedPush(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	world.write(t, "notes.txt", "added by nobody yet\n")
	filed := world.threads.File(t, sidecar.ThreadWhatUncommitted, "fix-cache")
	if filed == nil {
		t.Fatal("the scan did not find the uncommitted work")
	}
	runner, step := world.ready(t, filed.Version)
	world.noPush = true
	if evidence, err := runner.Publish(t.Context(), *step, nil); err == nil || evidence != nil || !strings.Contains(err.Error(), "the remote hung up") {
		t.Fatalf("published %+v, %v", evidence, err)
	}
	world.noPush = false
	if _, err := world.runner().Inspect(t.Context(), filed.Version, sidecar.ThreadFinishMerge); !errors.Is(err, sidecar.ErrThreadReviewChanged) {
		t.Fatalf("the committed work reads as uncommitted: %v", err)
	}
	open := world.threads.Look(t, filed.Version)
	if len(open) != 1 || open[0].Thread.What != sidecar.ThreadWhatUnpushed || open[0].Thread.Where.Branch != "fix-cache" ||
		*open[0].Thread.Source.RunId != *filed.Version.Thread.Source.RunId {
		t.Fatalf("the look left %d threads open: %+v", len(open), open)
	}
	runner, step = world.ready(t, open[0])
	if evidence, err := runner.Publish(t.Context(), *step, nil); err != nil || !evidence.Merged {
		t.Fatalf("publish: %+v, %v", evidence, err)
	}
	if content, _, _ := world.merged(t, "notes.txt"); content != "added by nobody yet\n" {
		t.Errorf("main's notes.txt is %q", content)
	}
}

// What the container does after the person looked is merged nowhere: a commit added before the enclave's push, and a
// file changed before its commit.
func TestThreadContainerFinishRefusesWhatThePersonDidNotSee(t *testing.T) {
	for _, what := range []sidecar.ThreadWhat{sidecar.ThreadWhatUnpushed, sidecar.ThreadWhatUncommitted} {
		world := newThreadContainerFinishWorld(t)
		world.branch(t)
		if what == sidecar.ThreadWhatUncommitted {
			world.write(t, "notes.txt", "seen\n")
		}
		filed := world.threads.File(t, what, "fix-cache")
		if filed == nil {
			t.Fatalf("%d: the scan did not find the work", what)
		}
		runner, step := world.ready(t, filed.Version)
		add := func() {
			world.beforePush = nil
			world.write(t, "other.txt", "never seen\n")
			world.git(t, "add", "other.txt")
			world.git(t, "commit", "-m", "one more")
		}
		if what == sidecar.ThreadWhatUnpushed {
			world.beforePush = add
		} else {
			world.write(t, "notes.txt", "changed since\n")
		}
		if evidence, err := runner.Publish(t.Context(), *step, nil); !errors.Is(err, sidecar.ErrThreadReviewChanged) || evidence != nil {
			t.Errorf("%d: published %+v, %v", what, evidence, err)
		}
		for _, name := range []string{"cache.json", "notes.txt", "other.txt"} {
			if content, held, _ := world.merged(t, name); held {
				t.Errorf("%d: main holds %s: %q", what, name, content)
			}
		}
	}
}

// The container's own config names the origin. It leads the person's device nowhere the enclave may not write, nor out
// of EVS, and work on no branch of its own is not merged.
func TestThreadContainerFinishRefusesOtherOrigins(t *testing.T) {
	world := newThreadContainerFinishWorld(t)
	world.branch(t)
	version := world.threads.File(t, sidecar.ThreadWhatUnpushed, "fix-cache").Version
	world.refuses = sidecar.ErrSidecarApprovalAuthority
	if _, err := world.runner().Inspect(t.Context(), version, ""); !errors.Is(err, sidecar.ErrThreadContainerRemoteForTest) || len(world.named) != 1 || world.named[0] != gitWorldUrl(world.world) {
		t.Errorf("an origin the enclave may not write: %v, asked of %v", err, world.named)
	}
	world.refuses = nil
	if _, err := world.runner().Inspect(t.Context(), version, sidecar.ThreadFinishPull); !errors.Is(err, sidecar.ErrThreadContainerPullForTest) {
		t.Errorf("a pull request in EVS: %v", err)
	}
	world.named = nil
	gitStock(t, world.work, "config", "remote.origin.url", "https://git.example/repo.git")
	if _, err := world.runner().Inspect(t.Context(), version, ""); !errors.Is(err, sidecar.ErrThreadContainerRemoteForTest) || len(world.named) != 0 {
		t.Errorf("an origin outside EVS: %v, asked of %v", err, world.named)
	}
	gitStock(t, world.work, "config", "remote.origin.url", gitWorldUrl(world.world))
	world.git(t, "switch", "main")
	world.write(t, "README.md", "on the default branch\n")
	version = world.threads.File(t, sidecar.ThreadWhatUncommitted, "main").Version
	if _, err := world.runner().Inspect(t.Context(), version, ""); !errors.Is(err, sidecar.ErrThreadContainerBranchForTest) {
		t.Errorf("work on the default branch: %v", err)
	}
}
