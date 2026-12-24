//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The daemon scanner's two clocks and the limits on where it looks (§36.8).
package sidecar

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// A symlink cannot turn an added folder into the home folder. A change that stops before the hour
// never reaches the review, and removing a folder stops further observations.
func TestThreadMonitorStableAddedFolders(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	monitor, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	alias := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(home, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", home, alias, "."} {
		if err := monitor.AddFolder(t.Context(), path); !errors.Is(err, ErrThreadFolderRefused) {
			t.Fatalf("admitted %q: %v", path, err)
		}
	}
	folder := filepath.Join(home, "src")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	threadTestGit(t, folder, "init", "-q", "-b", "main")
	threadTestGit(t, folder, "commit", "-q", "--allow-empty", "-m", "base")
	threadTestWrite(t, folder, "note", "first")
	if err := monitor.AddFolder(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(folder)
	if err != nil {
		t.Fatal(err)
	}
	if folders, err := monitor.Folders(t.Context()); err != nil || !slices.Equal(folders, []string{resolved}) {
		t.Fatalf("folders: %v %v", folders, err)
	}
	advance := func(by time.Duration, count int) {
		world.clock.Advance(by)
		if err := monitor.request(t.Context(), monitor.poll); err != nil {
			t.Fatal(err)
		}
		versions, err := store.List(t.Context())
		if err != nil || len(versions) != count {
			t.Fatalf("threads at %v: %d %v", world.clock.Now(), len(versions), err)
		}
	}
	advance(45*time.Minute, 0)
	threadTestWrite(t, folder, "note", "changed work")
	advance(15*time.Minute, 0)
	advance(45*time.Minute, 0)
	advance(15*time.Minute, 1)
	if err := monitor.RemoveFolder(t.Context(), resolved); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(folder, "note")); err != nil {
		t.Fatal(err)
	}
	advance(2*time.Hour, 1)
	versions, err := store.List(t.Context())
	if err != nil || !versions[0].Thread.State.Counted() {
		t.Fatalf("a removed folder closed a thread: %+v %v", versions, err)
	}
}

// The same text in two sessions is two questions. Only a recorded reply in the matching session
// closes one, and only the supported transcripts supply prose.
func TestThreadMonitorIdleAndEndedSessions(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	monitor, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	activity := ThreadSessionActivity{Source: ThreadSource{Kind: ThreadSourceSession, Harness: "codex", Folder: folder, Session: "one"}, LastMessage: "Done. Should I update the docs?"}
	if err := monitor.Session(t.Context(), activity); err != nil {
		t.Fatal(err)
	}
	advance := func(by time.Duration, count int) {
		world.clock.Advance(by)
		if err := monitor.request(t.Context(), monitor.poll); err != nil {
			t.Fatal(err)
		}
		versions, err := store.List(t.Context())
		if err != nil || len(versions) != count {
			t.Fatalf("threads at %v: %d %v", world.clock.Now(), len(versions), err)
		}
	}
	advance(45*time.Minute, 0)
	if err := monitor.Session(t.Context(), activity); err != nil {
		t.Fatal(err)
	}
	advance(45*time.Minute, 0)
	advance(15*time.Minute, 1)
	activity.Source.Session = "two"
	activity.Ended = true
	if err := monitor.Session(t.Context(), activity); err != nil {
		t.Fatal(err)
	}
	activity.Source.Harness = "another harness"
	if err := monitor.Session(t.Context(), activity); err != nil {
		t.Fatal(err)
	}
	advance(0, 2)
	if err := monitor.SessionReply(t.Context(), "codex", "one", "Yes"); err != nil {
		t.Fatal(err)
	}
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 2 {
		t.Fatal(err)
	}
	for _, version := range versions {
		thread := version.Thread
		if thread.Source.Harness != "codex" || thread.State.Counted() != (thread.Source.Session == "two") {
			t.Fatalf("wrong session affected: %+v", thread)
		}
		if thread.Source.Session == "one" && (thread.Close == nil || thread.Close.Evidence != ThreadEvidenceNextMessage || thread.Close.Text != "Yes") {
			t.Fatalf("missing answer: %+v", thread)
		}
	}
}

// A restart reads the sealed folder settings from the same store as the other local Harness state.
type threadTestLocalStore struct {
	*ThreadStore
	local SidecarStore
}

// The test world's persistent folder settings.
func (self *threadTestLocalStore) threadFoldersStore() (SidecarStore, error) {
	return self.local, nil
}

// A restart keeps the folders that the person registered, and a removed directory stays removed.
func TestThreadMonitorRestoresLocalFolders(t *testing.T) {
	threads, _ := newThreadTestStore(nil)
	store := &threadTestLocalStore{ThreadStore: threads, local: testWorkPlanReminderRegistryStore(t)}
	start := func() (*Harness, *ThreadMonitor) {
		t.Helper()
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
		monitor, err := world.harness.ThreadMonitor()
		if err != nil {
			t.Fatal(err)
		}
		return world.harness, monitor
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	folder := filepath.Join(home, "work")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(folder)
	if err != nil {
		t.Fatal(err)
	}
	first, watch := start()
	if err := watch.AddFolder(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	first.threads.close()
	if _, err := watch.Folders(t.Context()); !errors.Is(err, ErrHarnessThreadsUnavailable) {
		t.Fatalf("closed monitor: %v", err)
	}
	second, watch := start()
	if folders, err := watch.Folders(t.Context()); err != nil || !slices.Equal(folders, []string{resolved}) {
		t.Fatalf("restore: %v %v", folders, err)
	}
	if err := watch.RemoveFolder(t.Context(), resolved); err != nil {
		t.Fatal(err)
	}
	second.threads.close()
	_, watch = start()
	if folders, err := watch.Folders(t.Context()); err != nil || len(folders) != 0 {
		t.Fatalf("restored a removed folder: %v %v", folders, err)
	}
}

// An end hook followed at once by the person's reply keeps capture order even when
// the monitor has not yet seen the question.
func TestThreadMonitorQueuedSessionKeepsOrder(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	monitor, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	source := ThreadSource{Kind: ThreadSourceSession, Harness: "codex", Session: "one", Folder: t.TempDir()}
	changes := make(chan *ThreadVersion, 3)
	unlisten := store.AddListener(func(v *ThreadVersion) { changes <- v })
	defer unlisten()
	if err := monitor.ReportSession(ThreadSessionActivity{Source: source, LastMessage: "Should I file this?", Ended: true}); err != nil {
		t.Fatal(err)
	}
	if err := monitor.ReportSession(ThreadSessionActivity{Source: source, Reply: "Yes"}); err != nil {
		t.Fatal(err)
	}
	next := func() *Thread {
		t.Helper()
		select {
		case version := <-changes:
			return version.Thread
		case <-time.After(ScaledForTest(30 * time.Second)):
			t.Fatal("no thread change")
			return nil
		}
	}
	opened := next()
	closed := next()
	if !opened.State.Counted() || opened.Title != "Should I file this?" || closed.Id != opened.Id ||
		closed.State != ThreadStateFinished || closed.Close == nil || closed.Close.Evidence != ThreadEvidenceNextMessage || closed.Close.Text != "Yes" {
		t.Fatalf("question and reply: %+v %+v", opened, closed)
	}
}

// The local host's signed-policy lookup in a session scan.
type threadTestConnectedStore struct {
	*ThreadStore
	repository string
	remote     *ThreadRemoteSnapshot
}

// Only the expected repository has a connection.
func (self *threadTestConnectedStore) ThreadRepository(ctx context.Context, repository string) (string, *ThreadRemoteSnapshot, error) {
	if repository != self.repository {
		return "", nil, ErrThreadFolderRefused
	}
	return "", self.remote, nil
}

// An attached session scans the containing repository. Its configured connection
// supplies a pull request, while a neighbouring repository stays outside the scan.
func TestThreadMonitorConnectedSessionInSubdirectory(t *testing.T) {
	fixture := newThreadTestFixture(t)
	root, err := filepath.EvalSymlinks(fixture.work)
	if err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(root, "src")
	if err := os.MkdirAll(leaf, 0o700); err != nil {
		t.Fatal(err)
	}
	local, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: root})
	if err != nil || local.Unverified != nil {
		t.Fatalf("read fixture: %+v %v", local, err)
	}
	threads, _ := newThreadTestStore(nil)
	store := &threadTestConnectedStore{ThreadStore: threads, repository: root, remote: &ThreadRemoteSnapshot{
		DefaultBranch: "main",
		Heads:         map[string]EvsGitOid{"main": local.Branches["main"], "pushed-unmerged": local.Branches["pushed-unmerged"]},
		PullRequests:  []ThreadPullRequest{{Id: "#12", Branch: "pushed-unmerged", Tip: local.Branches["pushed-unmerged"], WaitsOn: ThreadWaitsOnReviewer}},
	}}
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	monitor, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	session := ThreadSessionActivity{Source: ThreadSource{Kind: ThreadSourceSession, Harness: "codex", Session: "one", Folder: leaf}, Ended: true}
	if err := monitor.Session(t.Context(), session); err != nil {
		t.Fatal(err)
	}
	versions, err := store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, version := range versions {
		thread := version.Thread
		if thread.Where.Repository != root || thread.Source.Folder != leaf {
			t.Fatalf("wrong repository: %+v", thread)
		}
		if thread.What == ThreadWhatPullRequest && thread.Where.PullRequest == "#12" && thread.WaitsOn == ThreadWaitsOnReviewer {
			found = true
		}
	}
	if !found {
		t.Fatal("missing connected pull request")
	}
	outer := t.TempDir()
	nested := filepath.Join(outer, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	threadTestGit(t, nested, "init", "-q", "-b", "main")
	if roots, err := threadSessionRepositories(t.Context(), outer); err != nil || len(roots) != 0 {
		t.Fatalf("unexpected nested scan: %+v %v", roots, err)
	}
}

// What a session's end finds is marked found, and what its agent filed itself is not. An added folder has no agent to
// have filed anything, and its scan marks nothing.
func TestThreadMonitorSessionEndMarksWhatItsAgentDidNotFile(t *testing.T) {
	fixture := newThreadTestFixture(t)
	root, err := filepath.EvalSymlinks(fixture.work)
	if err != nil {
		t.Fatal(err)
	}
	for _, ends := range []bool{true, false} {
		store, _ := newThreadTestStore(nil)
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
		monitor, err := world.harness.ThreadMonitor()
		if err != nil {
			t.Fatal(err)
		}
		source := ThreadSource{Kind: ThreadSourceSession, Harness: "codex", Session: "one", Folder: root}
		const filed = "pushed-unmerged"
		if ends {
			declared := &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Source: source, Title: "The totals", Why: "You merge it.", Where: ThreadWhere{Repository: root, Branch: filed}}
			if _, err := store.File(t.Context(), &ThreadFileArgs{Thread: declared, Source: RecordSourceObserved, Agent: true}); err != nil {
				t.Fatal(err)
			}
			if err := monitor.Session(t.Context(), ThreadSessionActivity{Source: source, Ended: true}); err != nil {
				t.Fatal(err)
			}
		} else {
			folder := ThreadSource{Kind: ThreadSourceFolder, Folder: root}
			for range 2 {
				if err := monitor.request(t.Context(), func(ctx context.Context) error { return monitor.scan(ctx, folder) }); err != nil {
					t.Fatal(err)
				}
				world.clock.Advance(store.Settings().FolderStable)
			}
		}
		versions, err := store.List(t.Context())
		if err != nil || len(versions) < 2 {
			t.Fatalf("%d threads: %v", len(versions), err)
		}
		for _, version := range versions {
			if thread := version.Thread; thread.Found != (ends && thread.Where.Branch != filed) {
				t.Fatalf("a session's end %t, and the thread is %+v", ends, thread)
			}
		}
	}
}

// A replaced folder can never transfer a choice to another registration on the same device.
func TestThreadMonitorRemoveRequiresOriginalRegistration(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	m, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first, second := filepath.Join(root, "a"), filepath.Join(root, "b")
	for _, folder := range []string{first, second} {
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := m.AddFolder(t.Context(), folder); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(second, first); err != nil {
		t.Fatal(err)
	}
	for _, choice := range []string{first, second + "/.", root + "/a/../b"} {
		if err := m.RemoveFolder(t.Context(), choice); !errors.Is(err, ErrThreadFolderRefused) {
			t.Fatalf("accepted alias %q %v", choice, err)
		}
	}
	if folders, err := m.Folders(t.Context()); err != nil || !slices.Equal(folders, []string{first, second}) {
		t.Fatalf("mutated %v %v", folders, err)
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if err := m.RemoveFolder(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if folders, err := m.Folders(t.Context()); err != nil || !slices.Equal(folders, []string{second}) {
		t.Fatalf("removed another registration %v %v", folders, err)
	}
}

// The device's own store, closed as it is before enrollment and while the keychain is locked.
type threadTestLockedStore struct {
	*threadTestLocalStore
	locked atomic.Bool
}

// See threadFoldersLocal.
func (self *threadTestLockedStore) threadFoldersStore() (SidecarStore, error) {
	if self.locked.Load() {
		return nil, ErrSidecarStoreLocked
	}
	return self.threadTestLocalStore.threadFoldersStore()
}

// A device that starts before its store opens reads the registered folders once it has, though no app asks for them.
func TestThreadMonitorRestoresFoldersAfterUnlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	threads, _ := newThreadTestStore(nil)
	store := &threadTestLockedStore{threadTestLocalStore: &threadTestLocalStore{ThreadStore: threads, local: testWorkPlanReminderRegistryStore(t)}}
	folder := filepath.Join(t.TempDir(), "work")
	if err := (&ThreadMonitor{local: store, folders: map[string]map[string]threadFolderFinding{folder: {}}}).saveFolders(); err != nil {
		t.Fatal(err)
	}
	store.locked.Store(true)
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Threads: store})
	monitor, err := world.harness.ThreadMonitor()
	if err != nil {
		t.Fatal(err)
	}
	// what the monitor watches, without the list's own read
	watched := func() (folders []string, next time.Time) {
		if err := monitor.request(ctx, func(context.Context) error {
			folders, next = slices.Collect(maps.Keys(monitor.folders)), monitor.nextLoad
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return folders, next
	}
	retry := store.Settings().FolderRetry
	if folders, next := watched(); len(folders) != 0 || !next.Equal(world.clock.Now().Add(retry)) {
		t.Fatalf("a locked device watches %q and reads again at %v", folders, next)
	}
	store.locked.Store(false)
	world.clock.Advance(retry)
	for {
		folders, next := watched()
		if next.IsZero() {
			if !slices.Equal(folders, []string{folder}) {
				t.Fatalf("the unlocked device watches %q", folders)
			}
			return
		}
	}
}
