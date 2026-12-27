//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A Drop or a Restore that stops on its way, and a Restore into a folder that went on (DESIGN-COMPUTE §36.13). Stock Git
// makes and reads the fixtures.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The holder's files, whose next removal or restoration the process does not survive.
type threadDropStopping struct {
	threadDropFiles
	stop func(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error
}

func (self *threadDropStopping) remove(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.stop(ctx, t, snapshot)
}

func (self *threadDropStopping) restore(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.stop(ctx, t, snapshot)
}

// A repository with uncommitted work in it, or in a worktree of it, whose thread a person drops.
type threadDropSettleWorld struct {
	root         string
	repo         string
	tree         string
	registration string
	harness      *Harness
	store        *ThreadStore
	evs          *threadTestArchive
	filed        *ThreadVersion
	status       string
}

// The work lies in the repository's own checkout where tree is empty, else in the worktree feature under it.
func newThreadDropSettleWorld(t *testing.T, tree string) *threadDropSettleWorld {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	world := &threadDropSettleWorld{root: root, repo: filepath.Join(root, "repo")}
	threadTestGit(t, root, "init", "-q", "-b", "main", world.repo)
	threadTestWrite(t, world.repo, ".gitignore", "build.cache\n")
	threadTestWrite(t, world.repo, "file", "initial\n")
	threadTestWrite(t, world.repo, "gone", "kept by its commit\n")
	threadTestGit(t, world.repo, "add", ".")
	threadTestGit(t, world.repo, "commit", "-q", "-m", "Initial")
	world.tree = world.repo
	if tree != "" {
		world.tree = filepath.Join(root, tree, "feature")
		world.registration = filepath.Join(world.repo, ".git", "worktrees", "feature")
		threadTestGit(t, world.repo, "worktree", "add", "-qb", "work", world.tree)
	}
	threadTestWrite(t, world.tree, "file", "staged\n")
	threadTestGit(t, world.tree, "add", "file")
	threadTestWrite(t, world.tree, "file", "unstaged\n")
	if err := os.Mkdir(filepath.Join(world.tree, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, world.tree, "docs/page", "untracked\n")
	threadTestWrite(t, world.tree, "build.cache", "ignored\n")
	if err := os.Remove(filepath.Join(world.tree, "gone")); err != nil {
		t.Fatal(err)
	}
	world.status = threadTestGit(t, world.tree, "status", "--porcelain")
	world.harness, world.store, world.evs = threadDropFixture(t, root)
	return world
}

// What the scan finds of the work.
func (self *threadDropSettleWorld) scan(t *testing.T, found func(*Thread) bool) *Thread {
	t.Helper()
	scan, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: self.repo})
	if err != nil || scan.Unverified != nil {
		t.Fatalf("the scan %+v, %v", scan, err)
	}
	at := slices.IndexFunc(scan.Findings, found)
	if at < 0 {
		t.Fatalf("the scan found %+v", scan.Findings)
	}
	finding := scan.Findings[at]
	finding.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: self.root}
	return finding
}

func (self *threadDropSettleWorld) file(t *testing.T, found func(*Thread) bool) {
	t.Helper()
	self.filed = threadActionFixture(t, self.store, self.scan(t, found))
}

func threadDropWorktreeFound(t *Thread) bool    { return t.What == ThreadWhatWorktree }
func threadDropUncommittedFound(t *Thread) bool { return t.What == ThreadWhatUncommitted }

func (self *threadDropSettleWorld) preview(t *testing.T, verb string) (*ThreadChoice, *ThreadPreview, error) {
	t.Helper()
	choice := &ThreadChoice{Id: threadReviewId(self.filed.Thread.Id), Verb: verb}
	sheet, err := self.harness.PreviewThread(t.Context(), choice)
	return choice, sheet, err
}

// The person's decision, seen and confirmed.
func (self *threadDropSettleWorld) decide(t *testing.T, verb string) *ThreadPreview {
	t.Helper()
	choice, sheet, err := self.preview(t, verb)
	if err != nil || sheet.Blocked != "" {
		t.Fatalf("the %s sheet %+v, %v", verb, sheet, err)
	}
	if err := self.harness.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
		t.Fatalf("%s: %v", verb, err)
	}
	return sheet
}

// The person decides, and the holder's process ends where change leaves the folder. It is back afterwards.
func (self *threadDropSettleWorld) stop(t *testing.T, verb string, change func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot)) {
	t.Helper()
	drops := self.harness.threads.work.drops
	files := drops.files
	ctx, end := context.WithCancel(t.Context())
	defer end()
	drops.files = &threadDropStopping{threadDropFiles: files, stop: func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) error {
		change(ctx, thread, snapshot)
		end()
		return ctx.Err()
	}}
	defer func() { drops.files = files }()
	choice, sheet, err := self.preview(t, verb)
	if err != nil {
		t.Fatalf("the %s sheet: %v", verb, err)
	}
	if err := self.harness.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed); err == nil {
		t.Fatalf("%s went on past the end of its process", verb)
	}
}

// What the monitor does when the process is back, and what stands then: the thread's state and its journal's phase.
func (self *threadDropSettleWorld) settled(t *testing.T) (ThreadState, string) {
	t.Helper()
	drops := self.harness.threads.work.drops
	if err := drops.reconcile(t.Context()); err != nil {
		t.Fatalf("the journal is not settled: %v", err)
	}
	version, err := self.store.Get(t.Context(), self.filed.Thread.Id)
	if err != nil {
		t.Fatal(err)
	}
	journals, err := drops.journals()
	if err != nil || len(journals) != 1 {
		t.Fatalf("journals %+v, %v", journals, err)
	}
	return version.Thread.State, journals[0].Phase
}

// All of the work as it was, but for its ignored files.
func (self *threadDropSettleWorld) whole(t *testing.T, when string) {
	t.Helper()
	if status := threadTestGit(t, self.tree, "status", "--porcelain"); status != self.status {
		t.Errorf("%s: the status is %q, not %q", when, status, self.status)
	}
	if staged := threadTestGit(t, self.tree, "show", ":file"); staged != "staged\n" {
		t.Errorf("%s: %q is staged", when, staged)
	}
	for name, want := range map[string]string{"file": "unstaged\n", "docs/page": "untracked\n"} {
		if content, err := os.ReadFile(filepath.Join(self.tree, name)); err != nil || string(content) != want {
			t.Errorf("%s: %s is %q, %v", when, name, content, err)
		}
	}
	for _, name := range []string{
		filepath.Join(self.tree, threadDropPart), filepath.Join(self.repo, gitIndexLockName), filepath.Join(self.repo, threadStashLockName),
		filepath.Join(self.repo, ".git", "worktrees", "feature", "locked"),
	} {
		if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %s is left, %v", when, name, err)
		}
	}
}

func (self *threadDropSettleWorld) branch(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(threadTestGit(t, self.tree, "rev-parse", "--abbrev-ref", "HEAD"))
}

// Everything the removal of the worktree takes, in its order: its lock first and its registration last.
func (self *threadDropSettleWorld) removals(t *testing.T) []func() error {
	t.Helper()
	remove := func(name string) func() error { return func() error { return os.Remove(name) } }
	steps := []func() error{func() error { return os.WriteFile(filepath.Join(self.registration, "locked"), nil, 0o600) }}
	names := func(directory string, last ...string) {
		found := []string{}
		if err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
			if err == nil && name != directory && !slices.Contains(last, name) {
				found = append(found, name)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		slices.Reverse(found)
		for _, name := range append(append(found, last...), directory) {
			steps = append(steps, remove(name))
		}
	}
	names(self.tree, filepath.Join(self.tree, ".git"))
	names(self.registration, filepath.Join(self.registration, "index"), filepath.Join(self.registration, "locked"))
	return steps
}

// Wherever the removal of a worktree stops, no work is lost to the person: what is gone comes back, and once all of it is
// gone it is in the archive.
func TestThreadDropPutsBackAWorktreeWhoseRemovalStopped(t *testing.T) {
	for at := 0; ; at += 1 {
		world := newThreadDropSettleWorld(t, "trees")
		world.file(t, threadDropWorktreeFound)
		steps := world.removals(t)
		if len(steps) < at {
			break
		}
		world.stop(t, ThreadDrop, func(context.Context, *Thread, *threadDropSnapshot) {
			for _, step := range steps[:at] {
				if err := step(); err != nil {
					t.Fatal(err)
				}
			}
		})
		state, phase := world.settled(t)
		if at < len(steps) {
			if state != ThreadStateOpen || phase != "retired" {
				t.Fatalf("stopped after %d of %d steps: the thread is %v and its journal %q", at, len(steps), state, phase)
			}
			world.whole(t, "put back")
			if branch := world.branch(t); branch != "work" {
				t.Errorf("the worktree is on %q", branch)
			}
			// the person can look at it again and drop it
			where := world.scan(t, threadDropWorktreeFound).Where
			if _, err := world.store.Change(t.Context(), world.filed.Thread.Id, RecordSourceObserved, func(t *Thread) error { t.Where = where; return nil }); err != nil {
				t.Fatal(err)
			}
			if _, _, err := world.preview(t, ThreadDrop); err != nil {
				t.Errorf("stopped after %d steps: the work can't be dropped again: %v", at, err)
			}
			continue
		}
		if state != ThreadStateDropped || phase != "dropped" {
			t.Fatalf("all of it is gone, the thread is %v and its journal %q", state, phase)
		}
		world.decide(t, ThreadRestore)
		world.whole(t, "restored")
	}
}

// A removal that fails, and not only one whose process ends, leaves no work half removed.
func TestThreadDropPutsBackAWorktreeWhoseRemovalFailed(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	world.file(t, threadDropWorktreeFound)
	refused := errors.New("the volume went read only")
	drops := world.harness.threads.work.drops
	files := drops.files
	drops.files = &threadDropStopping{threadDropFiles: files, stop: func(context.Context, *Thread, *threadDropSnapshot) error {
		if err := os.Remove(filepath.Join(world.tree, "docs", "page")); err != nil {
			t.Fatal(err)
		}
		return refused
	}}
	choice, sheet, err := world.preview(t, ThreadDrop)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.harness.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); !errors.Is(err, refused) {
		t.Fatalf("the person is told %v", err)
	}
	world.whole(t, "at once")
	drops.files = files
	if state, phase := world.settled(t); state != ThreadStateOpen || phase != "retired" {
		t.Fatalf("the thread is %v and its journal %q", state, phase)
	}
}

// Where a person's own work stands in place of the saved one by now, nothing is written over it. The archive stays theirs
// to open once they moved it.
func TestThreadDropKeepsWhatStandsWhereItsRemovalStopped(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	world.file(t, threadDropWorktreeFound)
	later := func() {
		t.Helper()
		if err := os.Remove(filepath.Join(world.tree, "docs", "page")); err != nil {
			t.Fatal(err)
		}
		threadTestWrite(t, world.tree, "file", "later\n")
	}
	stands := func(when string, directory string) {
		t.Helper()
		if content, err := os.ReadFile(filepath.Join(directory, "file")); err != nil || string(content) != "later\n" {
			t.Fatalf("%s the person's own file is %q, %v", when, content, err)
		}
		if _, err := os.Lstat(filepath.Join(directory, "docs", "page")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s part of the archive was put beside it: %v", when, err)
		}
	}
	refused := func(words string) {
		t.Helper()
		if _, _, err := world.preview(t, ThreadRestore); err == nil || !strings.Contains(err.Error(), words) {
			t.Fatalf("the person is told %v, and not %q", err, words)
		}
	}
	world.stop(t, ThreadDrop, func(context.Context, *Thread, *threadDropSnapshot) { later() })
	if state, phase := world.settled(t); state != ThreadStateDropped || phase != "dropped" {
		t.Fatalf("the thread is %v and its journal %q", state, phase)
	}
	stands("after the Drop", world.tree)
	refused("Something stands at " + world.tree + " now. Move it, then restore this")
	moved := filepath.Join(world.root, "moved")
	if err := os.Rename(world.tree, moved); err != nil {
		t.Fatal(err)
	}
	refused("Git holds another worktree as feature here")
	threadTestGit(t, world.repo, "worktree", "prune")
	stands("moved,", moved)

	// the Restore stops as well, and the person writes there before the holder is back
	files := world.harness.threads.work.drops.files
	world.stop(t, ThreadRestore, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
		if err := files.restore(ctx, thread, snapshot); err != nil {
			t.Fatal(err)
		}
		later()
	})
	if state, phase := world.settled(t); state != ThreadStateDropped || phase != "dropped" {
		t.Fatalf("after the Restore the thread is %v and its journal %q", state, phase)
	}
	stands("after the Restore", world.tree)
	threadTestGit(t, world.repo, "worktree", "remove", "--force", world.tree)
	world.decide(t, ThreadRestore)
	world.whole(t, "restored")
}

// Wherever a Restore stops, the rest of the work follows, and its thread is open again.
func TestThreadRestoreThatStoppedIsFinished(t *testing.T) {
	for at := 0; ; at += 1 {
		world := newThreadDropSettleWorld(t, "trees")
		world.file(t, threadDropWorktreeFound)
		world.decide(t, ThreadDrop)
		files := world.harness.threads.work.drops.files
		whole := false
		world.stop(t, ThreadRestore, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
			if err := files.restore(ctx, thread, snapshot); err != nil {
				t.Fatal(err)
			}
			// the last at files it wrote are not there yet, and the next is there in part, under no name of the person's
			written := []string{filepath.Join(world.tree, ".git"), filepath.Join(world.registration, "index")}
			for name := range snapshot.Metadata {
				if name != ".git" {
					written = append(written, filepath.Join(world.registration, name))
				}
			}
			for _, file := range snapshot.Work {
				written = append(written, filepath.Join(world.tree, file.Path))
			}
			whole = len(written) < at
			if whole {
				return
			}
			for _, name := range written[:at] {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			threadTestWrite(t, world.tree, threadDropPart, "unst")
		})
		if whole {
			break
		}
		if state, phase := world.settled(t); state != ThreadStateOpen || phase != "restored" {
			t.Fatalf("%d files short: the thread is %v and its journal %q", at, state, phase)
		}
		world.whole(t, "finished")
		if branch := world.branch(t); branch != "work" {
			t.Errorf("the worktree is on %q", branch)
		}
	}
}

// While the holder is still to finish a Restore, its thread says so and asks for nothing.
func TestThreadRestoreThatStoppedSaysItGoesOn(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	world.file(t, threadDropWorktreeFound)
	world.decide(t, ThreadDrop)
	world.stop(t, ThreadRestore, func(context.Context, *Thread, *threadDropSnapshot) {})
	if _, sheet, err := world.preview(t, ThreadRestore); err != nil || !strings.HasPrefix(sheet.Blocked, "This is on its way back. ") || sheet.Digest != "" {
		t.Fatalf("the sheet %+v, %v", sheet, err)
	}
	// nothing of it was put back, so the person decides again
	if state, phase := world.settled(t); state != ThreadStateDropped || phase != "dropped" {
		t.Fatalf("the thread is %v and its journal %q", state, phase)
	}
	world.decide(t, ThreadRestore)
	world.whole(t, "restored")
}

// In the days until a Restore the repository goes on: Git tidies its registrations and its objects away, and the branch
// is deleted, moves, or is checked out elsewhere.
func TestThreadRestoreOfAWorktreeWhoseRepositoryWentOn(t *testing.T) {
	for _, test := range []struct {
		name   string
		goesOn func(world *threadDropSettleWorld, git func(args ...string) string)
		branch string
	}{
		{name: "it stays as it was", goesOn: func(*threadDropSettleWorld, func(args ...string) string) {}, branch: "work"},
		{name: "its folders are tidied away", branch: "work", goesOn: func(world *threadDropSettleWorld, git func(args ...string) string) {
			git("worktree", "prune")
			if err := os.RemoveAll(filepath.Join(world.repo, ".git", "worktrees")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Dir(world.tree)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "its branch is deleted", branch: "work", goesOn: func(world *threadDropSettleWorld, git func(args ...string) string) {
			git("branch", "-qD", "work")
			git("reflog", "expire", "--expire=now", "--all")
			git("gc", "-q", "--prune=now")
		}},
		{name: "its branch went on", branch: "HEAD", goesOn: func(world *threadDropSettleWorld, git func(args ...string) string) {
			git("branch", "-qf", "work", strings.TrimSpace(git("commit-tree", "-p", "work", "-m", "Later", "work^{tree}")))
		}},
		{name: "its branch is checked out elsewhere", branch: "HEAD", goesOn: func(world *threadDropSettleWorld, git func(args ...string) string) {
			git("worktree", "add", "-q", filepath.Join(world.root, "again"), "work")
		}},
	} {
		world := newThreadDropSettleWorld(t, "trees")
		git := func(args ...string) string { return threadTestGit(t, world.repo, args...) }
		// a commit of the work's own, which only its branch has
		threadTestWrite(t, world.tree, "file", "committed\n")
		threadTestGit(t, world.tree, "commit", "-qam", "The work's own commit")
		threadTestWrite(t, world.tree, "file", "staged\n")
		threadTestGit(t, world.tree, "add", "file")
		threadTestWrite(t, world.tree, "file", "unstaged\n")
		world.status = threadTestGit(t, world.tree, "status", "--porcelain")
		tip := threadTestGit(t, world.tree, "rev-parse", "HEAD")
		world.file(t, threadDropWorktreeFound)
		world.decide(t, ThreadDrop)
		test.goesOn(world, git)
		moved := git("for-each-ref", "--format=%(objectname)", "refs/heads/work")
		sheet := world.decide(t, ThreadRestore)
		if !slices.Contains(sheet.Lines, threadRestoreLines(ThreadWhatWorktree)[0]) {
			t.Errorf("%s: the sheet says %q", test.name, sheet.Lines)
		}
		world.whole(t, test.name)
		if branch, head := world.branch(t), threadTestGit(t, world.tree, "rev-parse", "HEAD"); branch != test.branch || head != tip {
			t.Errorf("%s: the worktree is on %q at %q, not on %q at %q", test.name, branch, head, test.branch, tip)
		}
		if after := git("for-each-ref", "--format=%(objectname)", "refs/heads/work"); moved != "" && after != moved {
			t.Errorf("%s: the branch moved from %q to %q", test.name, moved, after)
		}
		git("fsck", "--strict", "--no-dangling")
	}
}

// Three stashes and the thread of the one that says which.
func newThreadDropStashWorld(t *testing.T, which string) *threadDropSettleWorld {
	t.Helper()
	world := newThreadDropSettleWorld(t, "")
	threadTestGit(t, world.repo, "reset", "-q", "--hard")
	for _, name := range []string{"first", "middle", "last"} {
		threadTestWrite(t, world.repo, "file", name+"\n")
		threadTestGit(t, world.repo, "stash", "push", "-qm", name)
	}
	at := map[string]string{"last": "stash@{0}", "middle": "stash@{1}", "first": "stash@{2}"}[which]
	oid := strings.TrimSpace(threadTestGit(t, world.repo, "rev-parse", at))
	world.file(t, func(t *Thread) bool { return t.What == ThreadWhatStash && t.Where.Oid.String() == oid })
	return world
}

func (self *threadDropSettleWorld) stashes(t *testing.T) string {
	t.Helper()
	return strings.ReplaceAll(threadTestGit(t, self.repo, "stash", "list", "--format=%gs"), "On main: ", "")
}

// A stash comes back on top of those a person made since, and every one of theirs stays.
func TestThreadRestoreOfAStashAfterNewerOnes(t *testing.T) {
	world := newThreadDropStashWorld(t, "middle")
	world.decide(t, ThreadDrop)
	threadTestWrite(t, world.repo, "file", "newer\n")
	threadTestGit(t, world.repo, "stash", "push", "-qm", "newer")
	threadTestGit(t, world.repo, "stash", "drop", "-q", "stash@{1}")
	world.decide(t, ThreadRestore)
	if stashes := world.stashes(t); stashes != "middle\nnewer\nfirst\n" {
		t.Errorf("the stashes are %q", stashes)
	}
	if content := threadTestGit(t, world.repo, "show", "stash@{0}:file"); content != "middle\n" {
		t.Errorf("the stash that came back holds %q", content)
	}
	threadTestGit(t, world.repo, "stash", "drop", "-q")
	if stashes := world.stashes(t); stashes != "newer\nfirst\n" {
		t.Errorf("after one is dropped the stashes are %q", stashes)
	}
}

// git keeps the stash in a ref and in the ref's log. A Drop or a Restore that stopped between the two leaves the person's
// stash as it was before or as it is after, and none of its locks.
func TestThreadDropOfAStashThatStoppedBetweenItsRefAndItsLog(t *testing.T) {
	for _, only := range []bool{false, true} {
		world := newThreadDropStashWorld(t, "last")
		if only {
			threadTestGit(t, world.repo, "stash", "drop", "-q", "stash@{2}")
			threadTestGit(t, world.repo, "stash", "drop", "-q", "stash@{1}")
		}
		before := world.stashes(t)
		ref := filepath.Join(world.repo, ".git", "refs", "stash")
		tip := threadTestGit(t, world.repo, "rev-parse", "refs/stash")
		locked := func(snapshot *threadDropSnapshot) {
			t.Helper()
			mark, err := snapshot.lockMark()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(world.repo, threadStashLockName), mark, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		world.stop(t, ThreadDrop, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
			locked(snapshot)
			below := ""
			if !only {
				below = threadTestGit(t, world.repo, "rev-parse", "stash@{1}")
			}
			if err := os.Remove(ref); err != nil {
				t.Fatal(err)
			}
			if below != "" {
				if err := os.WriteFile(ref, []byte(below), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		})
		if state, phase := world.settled(t); state != ThreadStateOpen || phase != "retired" {
			t.Fatalf("the thread is %v and its journal %q", state, phase)
		}
		if after := world.stashes(t); after != before || threadTestGit(t, world.repo, "rev-parse", "refs/stash") != tip {
			t.Errorf("the stashes were %q and are %q", before, after)
		}
		// the lock would keep the person's own Git out
		threadTestGit(t, world.repo, "stash", "drop", "-q")
	}

	world := newThreadDropStashWorld(t, "last")
	before := world.stashes(t)
	files := world.harness.threads.work.drops.files
	world.decide(t, ThreadDrop)
	log, err := os.ReadFile(filepath.Join(world.repo, threadStashLogName))
	if err != nil {
		t.Fatal(err)
	}
	world.stop(t, ThreadRestore, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
		if err := files.restore(ctx, thread, snapshot); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(world.repo, threadStashLogName), log, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if state, phase := world.settled(t); state != ThreadStateOpen || phase != "restored" {
		t.Fatalf("after the Restore the thread is %v and its journal %q", state, phase)
	}
	if after := world.stashes(t); after != before {
		t.Errorf("the stashes were %q and are %q", before, after)
	}
}

// Changes whose checkout has other commits by now come back as a stash, once, which Git gives back.
func TestThreadRestoreOfChangesWhoseCheckoutWentOn(t *testing.T) {
	world := newThreadDropSettleWorld(t, "")
	world.file(t, threadDropUncommittedFound)
	world.decide(t, ThreadDrop)
	threadTestWrite(t, world.repo, "other", "meanwhile\n")
	threadTestGit(t, world.repo, "add", "other")
	threadTestGit(t, world.repo, "commit", "-q", "-m", "Meanwhile")
	// work of the person's own that is not committed yet is not in the way
	threadTestWrite(t, world.repo, "other", "and more\n")
	files := world.harness.threads.work.drops.files
	world.stop(t, ThreadRestore, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
		if err := files.restore(ctx, thread, snapshot); err != nil {
			t.Fatal(err)
		}
	})
	if status := threadTestGit(t, world.repo, "status", "--porcelain"); status != " M other\n" {
		t.Fatalf("the checkout's own files are now %q", status)
	}
	if state, phase := world.settled(t); state != ThreadStateOpen || phase != "restored" {
		t.Fatalf("the thread is %v and its journal %q", state, phase)
	}
	if stashes := world.stashes(t); stashes != "changes restored from a dropped thread\n" {
		t.Fatalf("the stashes are %q", stashes)
	}
	threadTestGit(t, world.repo, "commit", "-qam", "Mine")
	threadTestGit(t, world.repo, "stash", "pop", "-q", "--index")
	world.whole(t, "popped")
	threadTestGit(t, world.repo, "fsck", "--strict", "--no-dangling")
}

// Wherever the removal of a checkout's changes stops, they come back as they were, the staged ones staged.
func TestThreadDropPutsBackChangesWhoseRemovalStopped(t *testing.T) {
	for at := 0; ; at += 1 {
		world := newThreadDropSettleWorld(t, "")
		world.file(t, threadDropUncommittedFound)
		in := func(name string) string { return filepath.Join(world.repo, name) }
		write := func(name string, content string) func() error {
			return func() error { return os.WriteFile(in(name), []byte(content), 0o644) }
		}
		steps := []func() error{
			func() error { return nil },
			func() error { return os.Remove(in("docs/page")) },
			func() error { return os.Remove(in("file")) },
			write("file", "initial\n"),
			write("gone", "kept by its commit\n"),
		}
		if len(steps) < at {
			break
		}
		world.stop(t, ThreadDrop, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
			mark, err := snapshot.lockMark()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(in(gitIndexLockName), mark, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, step := range steps[:at] {
				if err := step(); err != nil {
					t.Fatal(err)
				}
			}
		})
		if state, phase := world.settled(t); state != ThreadStateOpen || phase != "retired" {
			t.Fatalf("stopped after %d steps: the thread is %v and its journal %q", at, state, phase)
		}
		world.whole(t, "put back")
		if content, err := os.ReadFile(in("build.cache")); err != nil || string(content) != "ignored\n" {
			t.Errorf("an ignored file is %q, %v", content, err)
		}
		// another program's lock is not the holder's to take
		if err := os.WriteFile(in(gitIndexLockName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		snapshot := &threadDropSnapshot{What: ThreadWhatUncommitted}
		repo, closeRepo, err := world.harness.threads.work.drops.files.(*threadDropLocal).writable(t.Context(), world.filed.Thread)
		if err != nil {
			t.Fatal(err)
		}
		if lock, err := snapshot.takeLock(repo, gitIndexLockName); !errors.Is(err, ErrGitIndexLocked) {
			t.Errorf("another program's lock was taken: %+v, %v", lock, err)
		}
		closeRepo()
	}
}

// The scan that finds the work gone closes its thread by itself, before the holder has put the Drop on record.
func TestThreadDropSettlesAfterItsOwnScanSawTheWorkGone(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	world.file(t, threadDropWorktreeFound)
	files := world.harness.threads.work.drops.files
	world.stop(t, ThreadDrop, func(ctx context.Context, thread *Thread, snapshot *threadDropSnapshot) {
		if err := files.remove(ctx, thread, snapshot); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := world.store.Change(t.Context(), world.filed.Thread.Id, RecordSourceObserved, func(t *Thread) error {
		t.State = ThreadStateFinished
		t.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: world.store.Now().UnixMilli(), Evidence: ThreadEvidenceCleared, Text: "The worktree is gone"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if state, phase := world.settled(t); state != ThreadStateDropped || phase != "dropped" {
		t.Fatalf("the thread is %v and its journal %q", state, phase)
	}
	world.decide(t, ThreadRestore)
	world.whole(t, "restored")
}

// A tag with a message names no commit itself. A repository that has one can drop work like any other.
func TestThreadDropBesideATagWithAMessage(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	threadTestGit(t, world.repo, "tag", "-a", "v1", "-m", "The first release")
	world.file(t, threadDropWorktreeFound)
	world.decide(t, ThreadDrop)
	world.decide(t, ThreadRestore)
	world.whole(t, "restored")
}

// A repository larger than an archive: the archive holds what only the work has, and its Restore says what is missing where
// the repository lost the rest.
func TestThreadDropInARepositoryLargerThanAnArchive(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	large := bytes.Repeat([]byte("0123456789abcdef"), 16*1024)
	if err := os.WriteFile(filepath.Join(world.repo, "large"), large, 0o644); err != nil {
		t.Fatal(err)
	}
	threadTestGit(t, world.repo, "add", "large")
	threadTestGit(t, world.repo, "commit", "-q", "-m", "Large")
	threadTestGit(t, world.repo, "tag", "-a", "v1", "-m", "The first release")
	base := strings.TrimSpace(threadTestGit(t, world.repo, "rev-parse", "main"))
	threadTestGit(t, world.tree, "stash", "push", "-qu")
	threadTestGit(t, world.tree, "merge", "-q", "--ff-only", "main")
	threadTestGit(t, world.tree, "commit", "-q", "--allow-empty", "-m", "Only here")
	threadTestGit(t, world.tree, "stash", "pop", "-q", "--index")
	threadTestWrite(t, world.tree, "build.cache", "ignored\n")
	world.status = threadTestGit(t, world.tree, "status", "--porcelain")
	settings := world.store.Settings()
	settings.ArchiveByteCount = 128 * 1024
	world.file(t, threadDropWorktreeFound)
	sheet := world.decide(t, ThreadDrop)
	if !strings.Contains(strings.Join(sheet.Lines, "\n"), "This repository is too large to archive whole.") || settings.ArchiveByteCount < sheet.Loss.ArchiveBytes {
		t.Fatalf("the sheet of %d bytes says %q", sheet.Loss.ArchiveBytes, sheet.Lines)
	}
	snapshot := &threadDropSnapshot{}
	journals, err := world.harness.threads.work.drops.journals()
	if err != nil || len(journals) != 1 {
		t.Fatalf("journals %+v, %v", journals, err)
	}
	plain, err := journals[0].Receipt.read(t.Context(), world.evs.resolve, world.store.Now(), settings.ArchiveByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(plain, snapshot); err != nil || len(snapshot.Held) == 0 {
		t.Fatalf("the archive names %d objects it left, %v", len(snapshot.Held), err)
	}
	if _, kept := snapshot.Objects[base]; kept {
		t.Errorf("the archive holds a commit that main has")
	}
	threadTestGit(t, world.repo, "gc", "-q", "--prune=now")
	world.decide(t, ThreadRestore)
	world.whole(t, "restored")
	if content, err := os.ReadFile(filepath.Join(world.tree, "large")); err != nil || !bytes.Equal(content, large) {
		t.Errorf("the file the repository kept came back as %d bytes, %v", len(content), err)
	}

	// a repository that lost the commits the archive leans on
	snapshot.Held[0] = EvsGitOid{1}
	if err := snapshot.stillHeld(t.Context(), settings.Scan); !errors.Is(err, ErrThreadReviewChanged) || !strings.Contains(err.Error(), "Fetch them, then restore this") {
		t.Errorf("a repository without them says %v", err)
	}
}

// Work that no archive takes stays, and the person hears why.
func TestThreadDropOfMoreThanAnArchiveSaysSo(t *testing.T) {
	world := newThreadDropSettleWorld(t, "trees")
	if err := os.WriteFile(filepath.Join(world.tree, "large"), bytes.Repeat([]byte("0123456789abcdef"), 128*1024), 0o644); err != nil {
		t.Fatal(err)
	}
	world.store.Settings().ArchiveByteCount = 1024 * 1024
	world.file(t, threadDropWorktreeFound)
	if _, sheet, err := world.preview(t, ThreadDrop); err == nil || !strings.Contains(err.Error(), "this is more work than an archive takes, 1 MB at most") {
		t.Fatalf("the sheet %+v, %v", sheet, err)
	}
	if _, err := os.Lstat(filepath.Join(world.tree, "large")); err != nil {
		t.Fatal(err)
	}
}
