//go:build !ios_extension && !sidecar_http && !js

// "Left open" for sessions' folders (DESIGN-COMPUTE §7.5; owner decisions 1169, 1177): what is listed, what the device
// saves by itself once it can, and what the person deletes or pushes.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device whose agent has a repository in its folder, and its way to the network, which the test cuts.
type testHarnessKept struct {
	*testHarnessGitDevice
	starts *testHarnessStarts
	store  *ThreadStore
	// What the store files in.
	filed *threadTestLog
	// The answer to each use of the network, by which a save goes on.
	reach func(ctx context.Context) error
	// Holds one word once the network was asked for.
	asked chan struct{}
	// What says which repositories there are, once the session ended.
	network *harnessTestNetwork
}

func newTestHarnessKept(t *testing.T, starts *testHarnessStarts) *testHarnessKept {
	t.Helper()
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	store, filed := newThreadTestStore(nil)
	return &testHarnessKept{testHarnessGitDevice: device, starts: starts, store: store, filed: filed, asked: make(chan struct{}, 1), network: newHarnessTestNetwork(),
		reach: func(ctx context.Context) error { return nil }}
}

// Ends the session with reach as its network, and gives its folder's name.
func (self *testHarnessKept) close(reach func(ctx context.Context) error) string {
	self.t.Helper()
	folder := self.starts.registered()[self.agent.Run().Id()]
	self.through(self.world.harness, reach)
	self.agent.Close()
	return folder
}

// Has harness save with reach as its network.
func (self *testHarnessKept) through(harness *Harness, reach func(ctx context.Context) error) {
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
	harness.threads, harness.network = newHarnessThreads(harness, self.store), self.network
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

// Waits until the device asked for the network count times more, each time after a wait.
func (self *testHarnessKept) tries(count int) {
	self.t.Helper()
	for range count {
		select {
		case <-self.asked:
		default:
		}
		self.await(self.asked)
	}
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

// Loses the connection once a push has arrived: reads after it fail until it is back.
type testHarnessReadCut struct {
	next http.RoundTripper
	// Whether the next push that arrives cuts it, and whether it is cut.
	armed, cut atomic.Bool
	// The reads it failed.
	lost atomic.Int64
}

func (self *testHarnessReadCut) RoundTrip(request *http.Request) (*http.Response, error) {
	if strings.HasSuffix(request.URL.Path, "/read") && self.cut.Load() {
		self.lost.Add(1)
		return nil, errors.New("the connection is lost")
	}
	response, err := self.next.RoundTrip(request)
	if err == nil && response.StatusCode == http.StatusOK && strings.HasSuffix(request.URL.Path, "/push") && self.armed.Load() {
		self.cut.Store(true)
	}
	return response, err
}

// A session ends while the device is offline. Its folder stays and is listed with what it holds, and the device tries
// again by itself. Online, it goes on where a try stopped: in the push, and after it, before this folder knew that the push
// arrived and before the thread was filed. Then the commit stands on the run's own branch, an open thread names it, and the
// folder goes.
func TestHarnessKeptSavedOnceOnline(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("Kept.\n", "Add the note")
	run, offline := kept.agent.Run().Id(), errors.New("offline")
	online, uses := make(chan struct{}), 0
	client := kept.writer.test.client
	cut := &testHarnessReadCut{next: client.args.Transport}
	client.args.Transport, client.http.transport = cut, wrapSidecarApiTransport(cut)
	folder := kept.close(func(ctx context.Context) error {
		select {
		case <-online:
		default:
			return offline
		}
		// a try asks twice, for its look and for its push
		uses += 1
		switch uses {
		case 1:
			// the server knows no such branch yet, so the first try's push fails
		case 3:
			// the second try's push arrives, the fetch after it fails, and its thread isn't filed
			kept.writer.world.otherRef([]byte(threadRunBranch(run)))
			cut.armed.Store(true)
			kept.filed.refuse(offline)
		case 5:
			cut.armed.Store(false)
			cut.cut.Store(false)
			kept.filed.refuse(nil)
		}
		return nil
	})
	held := kept.kept()
	if held.Id != folder || held.Path != filepath.Join(kept.starts.parent, folder) || held.RunId != run || held.AgentId != kept.agent.Id() || held.Name != "coder" ||
		held.KeptMs == 0 || held.Former || held.Unread || len(held.Repositories) != 1 {
		t.Fatalf("%+v", held)
	}
	if row := *held.Repositories[0]; row != (HarnessKeptRepository{Directory: "work", Remote: kept.remote(), CommitCount: 1, Way: HarnessKeptSaves}) {
		t.Errorf("%+v", row)
	}
	// each try waits for the next one, and nothing is given up
	kept.tries(3)
	kept.starts.holds(folder, "Add the note")
	if threads, err := kept.store.List(t.Context()); err != nil || len(threads) != 0 {
		t.Fatalf("%d threads before anything was saved: %v", len(threads), err)
	}

	close(online)
	kept.await(nil)
	if kept.starts.stands(folder) {
		harness := kept.world.harness
		_, left := harness.saveKept(t.Context(), harness.folderSweep(false), folder)
		t.Errorf("the device didn't save the folder: %v", errors.Join(left...))
	}
	kept.gone(folder)
	if uses != 6 {
		t.Errorf("%d uses of the network, not two for each of three tries", uses)
	}
	if cut.lost.Load() == 0 {
		t.Error("no fetch failed after the second try's push")
	}
	threads, err := kept.store.List(t.Context())
	branch := threadRunBranch(run)
	if err != nil || len(threads) != 1 || threads[0].Thread.Where.Branch != branch {
		t.Fatalf("%d threads: %v", len(threads), err)
	}
	other := newTestHarnessGitDevice(t, kept.writer.otherDevice(t, "second device"), nil)
	events := other.prompt("What was saved?",
		testHarnessGitCall(t, "clone", "clone", other.remote(), "copy"),
		// a clone holds the default branch alone
		testHarnessGitCall(t, "fetch", "-C", "copy", "fetch", "origin", branch),
		testHarnessGitCall(t, "switch", "-C", "copy", "switch", branch),
		[3]string{"note", "read", `{"path":"copy/note.txt"}`})
	other.answered(events, "fetch", branch)
	other.answered(events, "switch", branch)
	other.answered(events, "note", "Kept.")
	if left, err := kept.world.harness.KeptFolders(t.Context()); err != nil || len(left.Folders) != 0 {
		t.Errorf("%+v, %v", left, err)
	}
}

// An app that starts without a network has no policy yet, and a right to write can go and come back. Neither gives a folder
// up, and only where the device will save it does it say so.
func TestHarnessKeptUntilThePolicyAllowsIt(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("Kept.\n", "Add the note")
	repoId, write := kept.writer.world.repoId, protocol.AclAction_ACL_ACTION_WRITE
	registered, _, _ := kept.world.harness.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	tool, remote := registered.(*GitTool), &GitRemoteUrl{Network: testHarnessGitNetwork, RepoId: repoId}
	stands := atomic.Bool{}
	kept.network.policy(false, write, repoId, false)
	kept.writer.world.otherRef([]byte(threadRunBranch(kept.agent.Run().Id())))
	folder := kept.close(func(ctx context.Context) error {
		if stands.Load() {
			return nil
		}
		// what the tool itself answers then
		_, err := tool.networkEvs(ctx, nil, remote)
		return err
	})
	kept.tries(3)
	if row := kept.kept().Repositories[0]; row.Way != HarnessKeptSaves {
		t.Errorf("before there is a policy: %+v", row)
	}
	kept.network.policy(true, write, repoId, true)
	stands.Store(true)
	kept.tries(3)
	if row := kept.kept().Repositories[0]; row.Way != HarnessKeptStays {
		t.Errorf("without the right to write: %+v", row)
	}
	kept.network.policy(true, write, repoId, false)
	kept.await(nil)
	kept.gone(folder)
}

// A session's folder whose lock file can't be written as it ends, as on a full disk, is marked by the device once it can,
// listed, and saved like any other.
func TestHarnessKeptWithoutItsMark(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("Kept.\n", "Add the note")
	lock := kept.agent.(*harnessAgent).workspace.lock
	unwritable, err := os.Open(lock.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.file.Close(); err != nil {
		t.Fatal(err)
	}
	if locked, err := gitLockFile(unwritable, true); err != nil || !locked {
		t.Fatalf("the lock: %v, %v", locked, err)
	}
	lock.file = unwritable
	online := atomic.Bool{}
	kept.writer.world.otherRef([]byte(threadRunBranch(kept.agent.Run().Id())))
	folder := kept.close(func(ctx context.Context) error {
		if online.Load() {
			return nil
		}
		return errors.New("offline")
	})
	kept.tries(2)
	held := kept.kept()
	if held.Id != folder || held.KeptMs == 0 || len(held.Repositories) != 1 || held.Repositories[0].Way != HarnessKeptSaves {
		t.Errorf("%+v", held)
	}
	online.Store(true)
	kept.await(nil)
	kept.gone(folder)
}

// Another device went on with the session, while this one's app was ended or while it was open without a network. The run ends here, and what
// is only in its folder is listed and saved by this device, as after any other end.
func TestHarnessKeptOfASessionThatWentOnElsewhere(t *testing.T) {
	for _, isOpen := range []bool{false, true} {
		func() {
			t.Log("the app is open as the other device takes the session", isOpen)
			starts := newTestHarnessStarts(t)
			kept := newTestHarnessKept(t, starts)
			kept.commitNote("Kept.\n", "Add the note")
			runId := kept.agent.Run().Id()
			folder := starts.registered()[runId]
			kept.writer.world.otherRef([]byte(threadRunBranch(runId)))
			app := &testKilledApp{testOfflineSession: newTestOfflineSession(t, runId)}
			app.die(t)
			starts.kill(kept.world.harness)
			if !isOpen {
				app.take(t).release()
			}
			online := atomic.Bool{}
			starts.prepare = func(harness *Harness) {
				harness.sessionClaims = app.first
				kept.through(harness, func(ctx context.Context) error {
					if online.Load() {
						return nil
					}
					return errors.New("offline")
				})
			}
			harness, opened, err := starts.next()
			kept.world.harness = harness
			if err != nil || (len(opened) == 1) != isOpen {
				t.Fatalf("%d agents, %v", len(opened), err)
			}
			if isOpen {
				app.link.set(testLinkFails(errTestNoRoute))
				app.take(t).release()
				app.link.set(nil)
				app.await(t, "the end of the run", opened[0].(*harnessAgent).lease, func() bool { return len(starts.registered()) == 0 })
			}
			if left := starts.registered(); len(left) != 0 {
				t.Fatalf("%v are open still", left)
			}
			// nobody has looked at the list
			select {
			case <-kept.asked:
			case <-time.After(ScaledForTest(20 * time.Second)):
				t.Fatal("the device doesn't begin to save the folder")
			}
			held := kept.kept()
			if held.Id != folder || held.RunId != runId || held.Name != "coder" || len(held.Repositories) != 1 {
				t.Fatalf("%+v", held)
			}
			if row := *held.Repositories[0]; row != (HarnessKeptRepository{Directory: "work", Remote: kept.remote(), CommitCount: 1, Way: HarnessKeptSaves}) {
				t.Errorf("%+v", row)
			}
			starts.holds(folder, "Add the note")
			online.Store(true)
			kept.await(nil)
			kept.gone(folder)
			if threads, err := kept.store.List(t.Context()); err != nil || len(threads) != 1 || threads[0].Thread.Where.Branch != threadRunBranch(runId) {
				t.Errorf("%d threads: %v", len(threads), err)
			}
		}()
	}
}

// Two clones of one repository in a session's folder go to the same branch: the second goes on from what the first saved,
// so the commits of both are in its history, and the folder goes.
func TestHarnessKeptOfASecondClone(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("In the first.\n", "Add the note")
	events := kept.prompt("Once more, beside it.",
		testHarnessGitCall(t, "clone", "clone", kept.remote(), "work2"),
		[3]string{"write", "write", `{"path":"work2/note.txt","content":"In the second.\n"}`},
		testHarnessGitCall(t, "add", "-C", "work2", "add", "-A"),
		testHarnessGitCall(t, "commit", "-C", "work2", "commit", "-m", "Another note"))
	kept.answered(events, "commit", "Another note")
	kept.writer.world.otherRef([]byte(threadRunBranch(kept.agent.Run().Id())))
	folder := kept.close(func(ctx context.Context) error { return nil })
	kept.await(nil)
	kept.gone(folder)
	if threads, err := kept.store.List(t.Context()); err != nil || len(threads) != 1 {
		t.Errorf("%d threads: %v", len(threads), err)
	}
	branch := threadRunBranch(kept.agent.Run().Id())
	other := newTestHarnessGitDevice(t, kept.writer.otherDevice(t, "second device"), nil)
	events = other.prompt("What was saved?",
		testHarnessGitCall(t, "clone", "clone", other.remote(), "copy"),
		testHarnessGitCall(t, "fetch", "-C", "copy", "fetch", "origin", branch),
		testHarnessGitCall(t, "switch", "-C", "copy", "switch", branch),
		testHarnessGitCall(t, "log", "-C", "copy", "log"))
	other.answered(events, "log", "Add the note")
	other.answered(events, "log", "Another note")
}

// A branch that a refused version stopped keeps no session's work in its repository from being saved: it has what stood
// before that version.
func TestHarnessKeptPastAStoppedBranch(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	kept.commitNote("Saved.\n", "Add the note")
	work := filepath.Join(kept.agent.(*harnessAgent).workspace.HostPath(), "work")
	tip, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, work, "rev-parse", "origin/main"))))
	if err != nil {
		t.Fatal(err)
	}
	world := kept.writer.world
	// a commit that claims a file its changes never write
	world.gitState["ghost"] = EvsGitOid(evsTestBytes("ghost blob", 20))
	world.pushGit(&tip, &evsTestGitCommit{files: map[string][]byte{"b": []byte("b\n")}})
	world.otherRef([]byte(threadRunBranch(kept.agent.Run().Id())))
	folder := kept.close(func(ctx context.Context) error { return nil })
	kept.gone(folder)
	if threads, err := kept.store.List(t.Context()); err != nil || len(threads) != 1 {
		t.Errorf("%d threads: %v", len(threads), err)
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

// Runs that can't be told.
type testHarnessUnreadRuns struct {
	*harnessStoreOpenRuns
}

func (self *testHarnessUnreadRuns) workspaceNames() (map[string]bool, error) {
	return nil, errors.New("a run doesn't read")
}

// The count is the list's, by the lock files alone. Neither says none while something that may be kept doesn't read, or
// was left by an earlier process and not looked into yet; and a session at work is nothing left behind (owner decision
// 1273).
func TestHarnessKeptCountIsNeverNoneUnread(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	own := starts.device.workspaceOwners().owner
	harness := starts.nextIn(instance, testNetworkId)
	ctx := t.Context()
	counts := func(what string, want int, wantErr error) {
		t.Helper()
		if count, err := harness.KeptFolderCount(ctx); count != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: %d, %v", what, count, err)
		}
		kept, err := harness.KeptFolders(ctx)
		harness.kept.interrupt()
		if !errors.Is(err, wantErr) || wantErr == nil && len(kept.Folders) != want {
			t.Errorf("%s: %+v, %v", what, kept, err)
		}
	}
	counts("no folder", 0, nil)
	starts.unsaved(harnessWorkspaceOwner{Instance: "another installation", Network: own.Network, Device: own.Device})
	counts("another installation's", 0, nil)
	starts.goes(starts.leftover(own))
	counts("one whose removal was cut short", 0, nil)

	folder := starts.unsaved(own)
	counts("before the sweep", 0, ErrHarnessKeptUnread)
	letGo := starts.hold(folder)
	counts("a session at work", 0, nil)
	runs := harness.openRuns
	unread := &testHarnessUnreadRuns{harnessStoreOpenRuns: runs.(*harnessStoreOpenRuns)}
	harness.openRuns = unread
	counts("one that may be an open run's, while the runs don't read", 0, ErrHarnessKeptUnread)
	harness.openRuns = runs
	letGo()
	harness.sweepWorkspaces(ctx)
	counts("after the sweep", 1, nil)

	harness.openRuns = unread
	counts("one that is marked, while the runs don't read", 1, nil)
	harness.openRuns = runs
	owners := harness.owners
	harness.owners = func() *harnessWorkspaceOwners { return nil }
	counts("an installation that isn't read", 0, ErrHarnessKeptUnread)
	harness.owners = owners

	other := starts.leftover(own)
	if err := os.WriteFile(filepath.Join(starts.parent, other+harnessWorkspaceLockSuffix), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	counts("one kept beside a lock file that doesn't read", 1, nil)
	if err := harness.DeleteKeptFolder(ctx, folder, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	counts("a lock file that doesn't read", 0, ErrHarnessKeptUnread)
	if err := errors.Join(os.Remove(filepath.Join(starts.parent, other)), os.Remove(filepath.Join(starts.parent, other+harnessWorkspaceLockSuffix))); err != nil {
		t.Fatal(err)
	}
	counts("nothing left", 0, nil)

	if err := os.Rename(starts.parent, starts.parent+".away"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// a file in a folder's place reads as no folder there, and a link to itself as neither
		if err := os.Symlink(starts.parent, starts.parent); err != nil {
			t.Skipf("no links here: %v", err)
		}
	} else if err := os.WriteFile(starts.parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	counts("a place that doesn't list", 0, ErrHarnessKeptUnread)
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
