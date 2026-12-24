//go:build !ios_extension && !sidecar_http && !js

// "Left open" for sessions' folders (DESIGN-COMPUTE §7.5; owner decisions 1169, 1177): what is listed, what the device
// saves by itself once it can, and what the person deletes or pushes.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A device whose agent has a repository in its folder, and its way to the network, which the test cuts.
type testHarnessKept struct {
	*testHarnessGitDevice
	starts *testHarnessStarts
	store  *ThreadStore
	// The answer to each use of the network, by which a save goes on.
	reach func(ctx context.Context) error
	// Holds one word once the network was asked for.
	asked chan struct{}
}

func newTestHarnessKept(t *testing.T, starts *testHarnessStarts) *testHarnessKept {
	t.Helper()
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	store, _ := newThreadTestStore(nil)
	return &testHarnessKept{testHarnessGitDevice: device, starts: starts, store: store, asked: make(chan struct{}, 1),
		reach: func(ctx context.Context) error { return nil }}
}

// Ends the session with reach as its network, and gives its folder's name.
func (self *testHarnessKept) close(reach func(ctx context.Context) error) string {
	self.t.Helper()
	folder, harness := self.starts.registered()[self.agent.Run().Id()], self.world.harness
	registered, _, _ := harness.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	tool := registered.(*GitTool)
	evsOf := tool.evsOf
	self.reach = reach
	tool.evsOf = func(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error) {
		select {
		case self.asked <- struct{}{}:
		default:
		}
		if err := self.reach(ctx); err != nil {
			return nil, err
		}
		return evsOf(ctx, call, remote)
	}
	harness.threads, harness.network = newHarnessThreads(harness, self.store), newHarnessTestNetwork()
	self.agent.Close()
	return folder
}

// The one kept folder.
func (self *testHarnessKept) kept() *HarnessKeptFolder {
	self.t.Helper()
	kept, err := self.world.harness.KeptFolders(self.t.Context())
	if err != nil || len(kept.Folders) != 1 {
		self.t.Fatalf("%+v, %v", kept, err)
	}
	return kept.Folders[0]
}

// Moves the clock on from wait to wait until the device's saves are over, or seen answers.
func (self *testHarnessKept) await(seen <-chan struct{}) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), 30*time.Second)
	defer cancel()
	harness, clock := self.world.harness, self.world.clock
	for {
		done := func() chan struct{} {
			harness.kept.stateLock.Lock()
			defer harness.kept.stateLock.Unlock()
			if harness.kept.cancel == nil {
				return nil
			}
			return harness.kept.done
		}()
		if done == nil {
			return
		}
		armed := func() chan struct{} {
			clock.stateLock.Lock()
			defer clock.stateLock.Unlock()
			return clock.armed
		}()
		clock.advanceIfDue(time.Hour)
		select {
		case <-done:
			return
		case <-seen:
			return
		case <-armed:
		case <-ctx.Done():
			self.t.Fatal("the device's saves didn't end")
		}
	}
}

// Nothing of a folder is left.
func (self *testHarnessKept) gone(folder string) {
	self.t.Helper()
	if self.starts.stands(folder) || self.starts.stands(folder+harnessWorkspaceLockSuffix) {
		self.t.Errorf("%s stands", folder)
	}
}

// The commit of a kept folder is still in it, under subject.
func (self *testHarnessStarts) holds(folder string, subject string) {
	self.t.Helper()
	if !self.stands(folder) || !self.stands(folder+harnessWorkspaceLockSuffix) {
		self.t.Fatalf("%s went with what wasn't saved in it", folder)
	}
	if found := gitStock(self.t, filepath.Join(self.parent, folder, "work"), "log", "-1", "--format=%s"); strings.TrimSpace(found) != subject {
		self.t.Errorf("%s holds %q", folder, found)
	}
}

// A session ends while the device is offline. Its folder stays and is listed with what it holds, the device tries again
// by itself, and once it is online the commit stands on the run's own branch, an open thread names it, and the folder
// goes.
func TestHarnessKeptSavedOnceOnline(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("Kept.\n", "Add the note")
	run, offline := kept.agent.Run().Id(), errors.New("offline")
	online := make(chan struct{})
	folder := kept.close(func(ctx context.Context) error {
		select {
		case <-online:
			return nil
		default:
			return offline
		}
	})
	held := kept.kept()
	if held.Id != folder || held.Path != filepath.Join(kept.starts.parent, folder) || held.RunId != run || held.AgentId != kept.agent.Id() || held.Name != "coder" ||
		held.KeptMs == 0 || held.Former || held.Unread || len(held.Repositories) != 1 {
		t.Fatalf("%+v", held)
	}
	if row := *held.Repositories[0]; row != (HarnessKeptRepository{Directory: "work", Remote: kept.remote(), CommitCount: 1, Way: HarnessKeptSaves}) {
		t.Errorf("%+v", row)
	}
	if count, err := kept.world.harness.UnsavedSessionCount(t.Context()); err != nil || count != 1 {
		t.Errorf("a sign-out would delete %d sessions' work: %v", count, err)
	}
	// each try waits for the next one, and nothing is given up
	for range 3 {
		select {
		case <-kept.asked:
		default:
		}
		kept.await(kept.asked)
	}
	kept.starts.holds(folder, "Add the note")
	if threads, err := kept.store.List(t.Context()); err != nil || len(threads) != 0 {
		t.Fatalf("%d threads before anything was saved: %v", len(threads), err)
	}

	close(online)
	kept.await(nil)
	kept.gone(folder)
	threads, err := kept.store.List(t.Context())
	if err != nil || len(threads) != 1 || !strings.HasPrefix(threads[0].Thread.Where.Branch, "ur/") {
		t.Fatalf("%d threads: %v", len(threads), err)
	}
	branch := threads[0].Thread.Where.Branch
	other := newTestHarnessGitDevice(t, kept.writer.otherDevice(t, "second device"), nil)
	events := other.prompt("What was saved?",
		testHarnessGitCall(t, "clone", "clone", other.remote(), "copy"),
		testHarnessGitCall(t, "switch", "-C", "copy", "switch", branch),
		[3]string{"note", "read", `{"path":"copy/note.txt"}`})
	other.answered(events, "note", "Kept.")
	if left, err := kept.world.harness.KeptFolders(t.Context()); err != nil || len(left.Folders) != 0 {
		t.Errorf("%+v, %v", left, err)
	}
}

// What no later try would save is tried once and stays: only the person's confirmed act deletes it.
func TestHarnessKeptDeletedByThePersonAlone(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("On main.\n", "Add the note")
	events := kept.prompt("Try something else.",
		testHarnessGitCall(t, "switch", "-C", "work", "switch", "-c", "other"),
		[3]string{"write", "write", `{"path":"work/note.txt","content":"On other.\n"}`},
		testHarnessGitCall(t, "commit", "-C", "work", "commit", "-am", "Another"),
		testHarnessGitCall(t, "back", "-C", "work", "switch", "main"))
	kept.answered(events, "commit", "Another")
	folder, ctx := kept.close(func(ctx context.Context) error { return nil }), t.Context()
	kept.await(nil)
	harness := kept.world.harness
	if row := kept.kept().Repositories[0]; row.CommitCount != 2 || row.Way != HarnessKeptStays {
		t.Errorf("%+v", row)
	}
	kept.await(nil)
	for want, act := range map[error]func() error{
		ErrSidecarActMode:      func() error { return harness.DeleteKeptFolder(ctx, folder, SidecarActMcp) },
		ErrHarnessKeptNotFound: func() error { return harness.DeleteKeptFolder(ctx, "../"+folder, SidecarActConfirmed) },
		ErrHarnessKeptNothing: func() error {
			_, err := harness.PrepareKeptPush(ctx, folder, "work", SidecarActConfirmed)
			return err
		},
	} {
		if err := act(); !errors.Is(err, want) {
			t.Errorf("%v, want %v", err, want)
		}
	}
	kept.starts.holds(folder, "Add the note")
	if err := harness.DeleteKeptFolder(ctx, folder, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	kept.gone(folder)
	if err := harness.DeleteKeptFolder(ctx, folder, SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptNotFound) {
		t.Errorf("the second time: %v", err)
	}
}

// The next start keeps what an earlier process left unsaved, whose session nobody knows. A folder of a network the
// installation was in before can only be deleted, one of another installation isn't shown, and one that something works
// in can't be deleted under it.
func TestHarnessKeptOfEarlierStarts(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	own := starts.device.workspaceOwners().owner
	unknown, former := starts.unsaved(own), starts.unsaved(harnessWorkspaceOwner{Instance: own.Instance, Network: "left", Device: "device there"})
	foreign := starts.unsaved(harnessWorkspaceOwner{Instance: "another installation", Network: own.Network, Device: own.Device})
	harness := starts.nextIn(instance, testNetworkId)
	ctx := t.Context()
	harness.sweepWorkspaces(ctx)
	list := func() map[string]*HarnessKeptFolder {
		kept, err := harness.KeptFolders(ctx)
		if err != nil {
			t.Fatal(err)
		}
		byName := map[string]*HarnessKeptFolder{}
		for _, folder := range kept.Folders {
			byName[folder.Id] = folder
		}
		return byName
	}
	folders := list()
	if len(folders) != 2 || folders[unknown] == nil || folders[former] == nil || folders[unknown].Former || !folders[former].Former {
		t.Fatalf("%+v", folders)
	}
	for name, folder := range folders {
		if len(folder.Repositories) != 1 || folder.Repositories[0].CommitCount != 1 || folder.Repositories[0].Way != HarnessKeptStays || folder.RunId != (Id{}) {
			t.Errorf("%s: %+v", name, folder)
		}
	}
	if count, err := harness.UnsavedSessionCount(ctx); err != nil || count != 1 {
		t.Errorf("a sign-out here would delete %d: %v", count, err)
	}
	harness.kept.interrupt()

	parent, err := os.OpenRoot(starts.parent)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	lock, err := lockHarnessFolder(parent, unknown)
	if err != nil {
		t.Fatal(err)
	}
	if err := harness.DeleteKeptFolder(ctx, unknown, SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptBusy) {
		t.Errorf("while something is at it: %v", err)
	}
	if err := lock.release(); err != nil {
		t.Fatal(err)
	}
	if err := harness.DeleteKeptFolder(ctx, foreign, SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptNotFound) {
		t.Errorf("another installation's: %v", err)
	}
	for _, name := range []string{unknown, former} {
		if err := harness.DeleteKeptFolder(ctx, name, SidecarActConfirmed); err != nil || starts.stands(name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if folders := list(); len(folders) != 0 {
		t.Errorf("%+v", folders)
	}
	starts.holdsItsCommit(foreign)
}

// The person erases the network while the device saves a folder of it: the save ends, and the folder goes with the rest.
func TestHarnessKeptErasedUnderASave(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	kept := newTestHarnessKept(t, starts)
	kept.commitNote("Goes.\n", "Add the note")
	saving := make(chan struct{})
	first := true
	folder := kept.close(func(ctx context.Context) error {
		if first {
			// the session's own end
			first = false
			return errors.New("offline")
		}
		close(saving)
		<-ctx.Done()
		return ctx.Err()
	})
	kept.await(saving)
	if err := instance.markNetworkErase(testNetworkId, true); err != nil {
		t.Fatal(err)
	}
	if err := instance.eraseWorkspaces(testNetworkId); err != nil {
		t.Fatal(err)
	}
	starts.device.networkId = nil
	kept.world.harness.endErasedRuns()
	kept.gone(folder)
}

// A session's commits for a git host wait for the person: only they push them, seeing the same card an agent's push has,
// and only what the card showed is sent. Where the host's branch moved on, nothing of it is replaced: the commits go
// beside it under a name of their own. The folder goes after it.
func TestHarnessKeptPushedByThePerson(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	host := newTestGitHostWorld(t, "acme/app.git")
	person := &testGitHostPerson{t: t, world: host, root: t.TempDir(), says: func(SidecarActionKind, string) bool { return false }}
	source, onHost := newTestGitHostSource(t), filepath.Join(host.server.root, "acme/app.git")
	source.write("README.md", "Read me first.\n")
	source.commit("First")
	gitStock(t, onHost, "fetch", "-q", source.dir, "main:main")
	registered, _, _ := kept.world.harness.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	registered.(*GitTool).hosts, registered.(*GitTool).personOf = person, testGitPerson
	events := kept.prompt("Add a note to the repository.",
		testHarnessGitCall(t, "clone", "clone", "git@code.example:acme/app.git", "work"),
		[3]string{"write", "write", `{"path":"work/note.txt","content":"Kept.\n"}`},
		testHarnessGitCall(t, "add", "-C", "work", "add", "-A"),
		testHarnessGitCall(t, "commit", "-C", "work", "commit", "-m", "Add the note"))
	kept.answered(events, "commit", "Add the note")
	folder, harness, ctx := kept.close(func(ctx context.Context) error { return nil }), kept.world.harness, t.Context()
	kept.await(nil)
	if row := *kept.kept().Repositories[0]; row != (HarnessKeptRepository{Directory: "work", Remote: "code.example/acme/app", Host: "code.example", CommitCount: 1, Way: HarnessKeptPushes}) {
		t.Errorf("%+v", row)
	}
	kept.await(nil)

	prepare := func() *HarnessKeptPush {
		t.Helper()
		push, err := harness.PrepareKeptPush(ctx, folder, "work", SidecarActConfirmed)
		if err != nil || push.Digest == "" || push.Page == nil || push.Removed {
			t.Fatalf("%+v, %v", push, err)
		}
		return push
	}
	value := func(page *ApprovalPage, id string) string {
		at := slices.IndexFunc(page.Lines, func(line *ApprovalLine) bool { return line.Id == id })
		if at < 0 || len(page.Lines[at].Values) != 1 {
			t.Fatalf("no line %s in %+v", id, page.Lines)
		}
		return page.Lines[at].Values[0].Text
	}
	shown := prepare()
	if repository, branch := value(shown.Page, "repository"), value(shown.Page, "branch"); repository != "code.example/acme/app" || branch != "main" {
		t.Errorf("the card names %q and %q", repository, branch)
	}
	source.write("README.md", "Moved on.\n")
	source.commit("Moved")
	gitStock(t, onHost, "fetch", "-q", source.dir, "main:main")
	for what, digest := range map[string]string{"to a branch that moved since it was shown": shown.Digest, "nobody was shown": ""} {
		if _, err := harness.SendKeptPush(ctx, folder, "work", digest, SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptChanged) {
			t.Errorf("a push %s: %v", what, err)
		}
	}
	access := host.authority.access.Repositories
	host.authority.access.Repositories = nil
	if _, err := harness.PrepareKeptPush(ctx, folder, "work", SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptNotListed) {
		t.Errorf("a repository that isn't on the list: %v", err)
	}
	host.authority.access.Repositories = access
	if refs := gitStock(t, onHost, "for-each-ref", "--format=%(refname)"); refs != "refs/heads/main\n" {
		t.Errorf("the host has %q before the person said yes", refs)
	}
	kept.starts.holds(folder, "Add the note")

	again := prepare()
	aside := value(again.Page, "branch")
	if !strings.HasPrefix(aside, "main-") {
		t.Errorf("the commits go to %q", aside)
	}
	if sent, err := harness.SendKeptPush(ctx, folder, "work", again.Digest, SidecarActConfirmed); err != nil || !sent.Removed {
		t.Fatalf("%+v, %v", sent, err)
	}
	kept.gone(folder)
	for branch, want := range map[string]string{"main": "Moved\nFirst\n", aside: "Add the note\nFirst\n"} {
		if subjects := gitStock(t, onHost, "log", "--format=%s", branch); subjects != want {
			t.Errorf("%s has %q", branch, subjects)
		}
	}
	if len(person.cards) != 0 {
		t.Errorf("an agent asked: %q", person.cards)
	}
}

// Each reason an act on a kept folder ends has its code, and a git host's keeps its own.
func TestHarnessKeptRefusals(t *testing.T) {
	codes := []string{}
	for _, err := range []error{ErrSidecarActMode, ErrHarnessKeptNotFound, ErrHarnessKeptBusy, ErrHarnessKeptNotListed, ErrHarnessKeptNothing, ErrHarnessKeptChanged, ErrGitHostNoKey} {
		refusal := HarnessKeptRefusalOf(errors.Join(err, fs.ErrInvalid))
		if refusal == nil || refusal.Code == "" || slices.Contains(codes, refusal.Code) {
			t.Fatalf("%v: %+v", err, refusal)
		}
		codes = append(codes, refusal.Code)
	}
	if refusal := HarnessKeptRefusalOf(errors.New("a disk's own words")); refusal != nil {
		t.Errorf("%+v", refusal)
	}
}
