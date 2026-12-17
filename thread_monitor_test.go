//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The daemon scanner's two clocks and the limits on where it looks (§36.8).
package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	if err := monitor.RemoveFolder(t.Context(), folder); err != nil {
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
	if err := watch.RemoveFolder(t.Context(), folder); err != nil {
		t.Fatal(err)
	}
	second.threads.close()
	_, watch = start()
	if folders, err := watch.Folders(t.Context()); err != nil || len(folders) != 0 {
		t.Fatalf("restored a removed folder: %v %v", folders, err)
	}
}
