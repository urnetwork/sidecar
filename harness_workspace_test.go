//go:build !ios_extension && !sidecar_http && !js

// A local workspace keeps the Harness clock, path restrictions and byte cap.
package sidecar

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Both storage implementations timestamp files and newly created parent
// folders from their own Harness, with or without an app host.
func TestHarnessWorkspacePublicationClock(t *testing.T) {
	clock := fixedClock{at: time.Unix(978307200, 0)}
	harness := &Harness{clock: clock, workspaceParent: t.TempDir(), workspaceCap: 1024, settings: DefaultHarnessSettings(), hostSet: make(chan struct{})}
	for _, host := range []HarnessHost{nil, &harnessTestHost{directory: t.TempDir(), mobile: true}} {
		harness.SetHost(host)
		args := harness.workspaceArgs()
		disk, err := newHarnessWorkspace(args)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { disk.Remove() })
		memory := newHarnessMemoryWorkspace(args)
		for _, store := range []struct {
			name  string
			write func(string, []byte) (string, error)
			names *workspaceNames
		}{
			{name: "disk", write: disk.WriteFile, names: &disk.names},
			{name: "memory", write: memory.WriteFile, names: &memory.names},
		} {
			if _, err := store.write("notes/a.md", []byte("a")); err != nil {
				t.Fatal(err)
			}
			paths := store.names.snapshot().paths
			for _, path := range []string{"notes", "notes/a.md"} {
				if row := paths[path]; row == nil || row.file.ChangedSeconds != clock.Now().Unix() {
					t.Errorf("%s %s did not use the Harness clock", store.name, path)
				}
			}
		}
	}
}

// A workspace in a test's temp directory with cap, removed at the test's end.
func newHarnessTestWorkspace(t *testing.T, capByteCount int64) *harnessWorkspace {
	t.Helper()
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), CapByteCount: capByteCount})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Remove() })
	return workspace
}

// `..` is refused wherever it stands, and a path's . components and repeated separators fold away.
func TestHarnessWorkspaceRefusesTraversal(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	for _, name := range []string{"..", "../outside.txt", "a/../../outside.txt", "a/..", `a\..\..\outside.txt`, "./a/../b"} {
		if _, err := workspace.WriteFile(name, []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("%q: %v", name, err)
		}
		if _, _, err := workspace.ReadFile(name, 1024); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("read %q: %v", name, err)
		}
	}
	held, err := workspace.WriteFile("./notes//today.md", []byte("x"))
	if err != nil || held != "notes/today.md" {
		t.Fatalf("a folded path: %q, %v", held, err)
	}
	if _, err := os.Stat(filepath.Join(workspace.HostPath(), "notes", "today.md")); err != nil {
		t.Fatal(err)
	}
	// a refusal names its rule, never a host path
	_, err = workspace.WriteFile("../x", []byte("x"))
	if strings.Contains(err.Error(), workspace.HostPath()) || strings.Contains(err.Error(), os.TempDir()) {
		t.Fatalf("a refusal names a host path: %v", err)
	}
}

// A symbolic link resolving outside the workspace is refused for reads and writes; one that stays inside is followed.
func TestHarnessWorkspaceRefusesSymlinkOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("host secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace.HostPath(), "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(workspace.HostPath(), "secret-link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"escape/secret.txt", "secret-link"} {
		if data, _, err := workspace.ReadFile(name, 1024); err == nil {
			t.Errorf("read %q through a link out: %q", name, data)
		}
	}
	if _, err := workspace.WriteFile("escape/planted.txt", []byte("x")); err == nil {
		t.Fatal("a write through a link out landed")
	}
	if _, err := os.Stat(filepath.Join(outside, "planted.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file appeared outside the workspace: %v", err)
	}
	// a link that stays inside is followed
	if _, err := workspace.WriteFile("inner/real.txt", []byte("inside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.txt", filepath.Join(workspace.HostPath(), "inner", "alias.txt")); err != nil {
		t.Fatal(err)
	}
	if data, _, err := workspace.ReadFile("inner/alias.txt", 1024); err != nil || string(data) != "inside" {
		t.Fatalf("a link inside: %q, %v", data, err)
	}
}

// A link that a repository brought, or a script made, is no way to write what git keeps: a config there runs programs.
func TestHarnessWorkspaceWritesNothingOfGitsThroughALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	clone := filepath.Join(workspace.HostPath(), "lamp")
	config := filepath.Join(clone, ".git", "config")
	if err := errors.Join(os.MkdirAll(filepath.Join(clone, ".git", "info"), 0o700), os.Mkdir(filepath.Join(clone, "sub"), 0o700), os.WriteFile(config, []byte("[core]\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"notes.md": ".git/config", "more.md": "notes.md", "g": ".git", "sub/up": "../.git/info", "sub/around": "../sub/../g", "here": "."} {
		if err := os.Symlink(target, filepath.Join(clone, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"lamp/notes.md", "lamp/more.md", "lamp/g/config", "lamp/sub/up/attributes", "lamp/sub/around/hooks/post-checkout", "lamp/here/.git/config", "lamp/here/g/config"} {
		if _, err := workspace.WriteFile(name, []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) || strings.Contains(err.Error(), workspace.HostPath()) {
			t.Errorf("%s: %v", name, err)
		}
	}
	held, err := os.ReadFile(config)
	_, attributesErr := os.Stat(filepath.Join(clone, ".git", "info", "attributes"))
	_, hooksErr := os.Stat(filepath.Join(clone, ".git", "hooks"))
	if err != nil || string(held) != "[core]\n" || !errors.Is(attributesErr, os.ErrNotExist) || !errors.Is(hooksErr, os.ErrNotExist) {
		t.Errorf("git's config holds %q, %v; attributes: %v; hooks: %v", held, err, attributesErr, hooksErr)
	}
	// nor the working copies of /evs, which are read and written at /evs
	copied := filepath.Join(workspace.HostPath(), harnessCopiesFolder, "one")
	if err := errors.Join(os.MkdirAll(copied, 0o700), os.WriteFile(filepath.Join(copied, "a.md"), []byte("theirs"), 0o600), os.Symlink("../"+harnessCopiesFolder, filepath.Join(clone, "e"))); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("lamp/e/one/b.md", []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) {
		t.Errorf("written into a working copy: %v", err)
	}
	_, _, readErr := workspace.ReadFile("lamp/e/one/a.md", 1024)
	_, _, statErr := workspace.Stat("lamp/e/one")
	_, _, listErr := workspace.ReadDir("lamp/e")
	for _, err := range []error{readErr, statErr, listErr} {
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a working copy read through a link: %v", err)
		}
	}
	// a clone that brings such a link is read as ever
	if data, _, err := workspace.ReadFile("lamp/more.md", 1024); err != nil || string(data) != "[core]\n" {
		t.Errorf("read through a link: %q, %v", data, err)
	}
}

// A link that git turns while a file is written by it never takes the write to git's own files.
func TestHarnessWorkspaceWritesWhereItLooked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	config := filepath.Join(workspace.HostPath(), "lamp", ".git", "config")
	if err := errors.Join(os.MkdirAll(filepath.Dir(config), 0o700), os.Mkdir(filepath.Join(workspace.HostPath(), "lamp", "sub"), 0o700), os.WriteFile(config, []byte("[core]\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	files, closeFiles, err := newGitWorkspaceFileSystem(workspace, "lamp")
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	turn := func(target string) error {
		return errors.Join(files.Symlink(target, "next"), files.Rename("next", "g"))
	}
	if err := turn("sub"); err != nil {
		t.Fatal(err)
	}
	turned := make(chan error, 1)
	go func() {
		for round := range 400 {
			if err := turn([]string{".git", "sub"}[round%2]); err != nil {
				turned <- err
				return
			}
		}
		turned <- nil
	}()
	for done := false; !done; {
		select {
		case err := <-turned:
			if err != nil {
				t.Fatal(err)
			}
			done = true
		default:
			_, _ = workspace.WriteFile("lamp/g/config", []byte("x"))
		}
	}
	if held, err := os.ReadFile(config); err != nil || string(held) != "[core]\n" {
		t.Errorf("git's config holds %q, %v", held, err)
	}
}

// Absolute host paths, drive letters, UNC paths, alternate data streams and a home directory are refused.
func TestHarnessWorkspaceRefusesAbsoluteAndWindowsPaths(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	for _, name := range []string{"/etc/hosts", `\Windows\win.ini`, `C:\Users\x.txt`, `C:x.txt`, "c:/x.txt", `\\server\share\x.txt`,
		"//server/share/x.txt", "notes.txt:hidden", "notes.txt::$DATA", "~/x.txt", "a/b:c/d"} {
		if _, err := workspace.WriteFile(name, []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// The cap counts every file beneath the root, a git worktree's among them, and is checked before a write lands; an
// overwrite counts the file it replaces as freed.
func TestHarnessWorkspaceCapCountsWorktrees(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1000)
	// what the bundled git checked out beneath the workspace, written beside the file tools
	worktree := filepath.Join(workspace.HostPath(), "repo")
	if err := os.MkdirAll(filepath.Join(worktree, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktree, "src", "main.go"), []byte(strings.Repeat("g", 600)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(worktree, "README"), []byte(strings.Repeat("r", 300)), 0o600); err != nil {
		t.Fatal(err)
	}
	if usage, err := workspace.Usage(); err != nil || usage != 900 {
		t.Fatalf("usage %d, %v", usage, err)
	}
	if _, err := workspace.WriteFile("notes.txt", []byte(strings.Repeat("n", 200))); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Fatalf("a write past the cap: %v", err)
	}
	if _, err := os.Stat(filepath.Join(workspace.HostPath(), "notes.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused write landed")
	}
	if _, err := workspace.WriteFile("notes.txt", []byte(strings.Repeat("n", 100))); err != nil {
		t.Fatalf("a write within the cap: %v", err)
	}
	// replacing the README's 300 bytes with 300 fits; with 301 it does not
	if _, err := workspace.WriteFile("repo/README", []byte(strings.Repeat("R", 300))); err != nil {
		t.Fatalf("an overwrite of the same size: %v", err)
	}
	if _, err := workspace.WriteFile("repo/README", []byte(strings.Repeat("R", 301))); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Fatalf("an overwrite past the cap: %v", err)
	}
}

// A run that is taken up again finds the files it left, where its folder still is or where an app's folder moved with the
// app: its record holds the folder's name alone. The names in them are found, and the cap counts them.
func TestHarnessWorkspaceOpenedAgain(t *testing.T) {
	for _, moved := range []bool{false, true} {
		parent := t.TempDir()
		harness := &Harness{clock: fixedClock{at: time.Unix(978307200, 0)}, log: NewNoopLogger(), workspaceParent: parent, workspaceCap: 1024, settings: DefaultHarnessSettings()}
		left, err := harness.watchedWorkspace(newHarnessWorkspace(harness.workspaceArgs()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := left.WriteFile("work/draft.md", []byte(strings.Repeat("d", 700))); err != nil {
			t.Fatal(err)
		}
		if err := harness.newWorkspaceRef(left).leave(harnessRunStays); err != nil {
			t.Fatal(err)
		}
		if _, err := left.WriteFile("late.md", []byte("x")); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
			t.Fatalf("a write after the workspace was left: %v", err)
		}
		open := &harnessOpenRun{RunId: NewId(), Workspace: left.folderName()}
		if moved {
			again := t.TempDir()
			for _, name := range []string{left.folderName(), left.folderName() + harnessWorkspaceLockSuffix} {
				if err := os.Rename(filepath.Join(parent, name), filepath.Join(again, name)); err != nil {
					t.Fatal(err)
				}
			}
			harness.workspaceParent = again
		}
		reopened, err := harness.reopenWorkspace(t.Context(), open)
		if err != nil {
			t.Fatal(err)
		}
		workspace := reopened.ref.workspace
		t.Cleanup(func() { workspace.Remove() })
		if !reopened.taken || reopened.note != harnessWorkspaceStandsNote || workspace.folderName() != left.folderName() || filepath.Dir(workspace.HostPath()) != harness.workspaceParent {
			t.Fatalf("moved %v: taken %v at %s, %q", moved, reopened.taken, workspace.HostPath(), reopened.note)
		}
		if content, _, err := workspace.ReadFile("work/draft.md", 1024); err != nil || len(content) != 700 {
			t.Fatalf("moved %v: the draft: %d bytes, %v", moved, len(content), err)
		}
		if row := workspace.names.snapshot().paths["work/draft.md"]; row == nil {
			t.Fatalf("moved %v: the draft's name is not found", moved)
		}
		if _, err := workspace.WriteFile("more.md", []byte(strings.Repeat("m", 400))); !errors.Is(err, ErrHarnessWorkspaceFull) {
			t.Fatalf("moved %v: a write past the cap, the draft counted: %v", moved, err)
		}
	}
}

// One that nothing was written to leaves no folder behind, and its run is taken up in a fresh one, whose agent hears of no
// files that are gone. It is so for a child that shared it too.
func TestHarnessWorkspaceLeftEmptyIsRemoved(t *testing.T) {
	starts := newTestHarnessStarts(t)
	starts.first(newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), starts.args()))
	parent := starts.world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	if _, err := starts.world.harness.launch(t.Context(), parent.id, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Workspace: "shared"}); err != nil {
		t.Fatal(err)
	}
	left := parent.workspace.folderName()
	starts.world.harness.Close()
	if starts.stands(left) || starts.stands(left+harnessWorkspaceLockSuffix) {
		t.Fatal("the empty workspace stands")
	}
	harness, reopened, err := starts.next()
	if err != nil || len(reopened) != 2 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	again, _ := harness.agentOf(parent.id)
	for _, agent := range reopened {
		agent := agent.(*harnessAgent)
		if name := agent.workspace.folderName(); name == left || name != again.workspace.folderName() || starts.registered()[agent.run.Id()] != name {
			t.Errorf("%s goes on in %s, and its record names %q", agent.name, name, starts.registered()[agent.run.Id()])
		}
		if agent.workspaceNote != "" {
			t.Errorf("%s hears of files it never had: %q", agent.name, agent.workspaceNote)
		}
	}
	if _, err := again.workspace.WriteFile("work.md", []byte("x")); err != nil {
		t.Fatal(err)
	}
}

// Only a folder of a workspace's own form is taken up: one under another name, a link, a file, or one that other
// accounts may open is left alone, and the run gets a fresh workspace.
func TestHarnessWorkspaceOpenedAgainRefusals(t *testing.T) {
	parent, elsewhere := t.TempDir(), t.TempDir()
	harness := &Harness{clock: fixedClock{at: time.Unix(978307200, 0)}, log: NewNoopLogger(), workspaceParent: parent, workspaceCap: 1024, settings: DefaultHarnessSettings()}
	// a workspace's own folder with its lock file, as a run that is gone left it
	made := func() string {
		hostPath, lock, err := makeHarnessFolder(parent, harness.workspaceOwner())
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(lock.release(), os.WriteFile(filepath.Join(hostPath, "kept.md"), []byte("kept"), 0o600)); err != nil {
			t.Fatal(err)
		}
		return hostPath
	}
	folder := func(name string) string {
		path := filepath.Join(parent, name)
		if err := errors.Join(os.Mkdir(path, 0o700), os.WriteFile(filepath.Join(path, "kept.md"), []byte("kept"), 0o600)); err != nil {
			t.Fatal(err)
		}
		return name
	}
	// something else under a workspace's own name, whose lock file still stands
	instead := func(put func(path string) error) string {
		path := made()
		if err := errors.Join(os.RemoveAll(path), put(path)); err != nil {
			if runtime.GOOS == "windows" {
				t.Skip("this account makes no links")
			}
			t.Fatal(err)
		}
		return filepath.Base(path)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "kept.md"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := instead(func(path string) error { return os.Symlink(elsewhere, path) })
	file := instead(func(path string) error { return os.WriteFile(path, []byte("kept"), 0o600) })
	missing := instead(func(path string) error { return nil })
	names := []string{folder("documents"), folder("ur-harness-"), folder("ur-harness-x1"), link, file, missing, ".", made()}
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0o755, 0o770} {
			path := made()
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			names = append(names, filepath.Base(path))
		}
	}
	for _, name := range names {
		path := name
		if !filepath.IsAbs(name) {
			path = filepath.Join(parent, name)
		}
		reopened, err := harness.reopenWorkspace(t.Context(), &harnessOpenRun{RunId: NewId(), Workspace: name})
		if err != nil {
			t.Fatal(err)
		}
		workspace := reopened.ref.workspace
		if reopened.taken || workspace.HostPath() == path || reopened.note != harnessWorkspaceGoneNote {
			t.Errorf("%s was taken up", filepath.Base(path))
		}
		if err := workspace.Remove(); err != nil {
			t.Error(err)
		}
		if name == missing {
			continue
		}
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s was not left alone: %v", filepath.Base(path), err)
		}
	}
	if content, err := os.ReadFile(filepath.Join(elsewhere, "kept.md")); err != nil || string(content) != "kept" {
		t.Errorf("what the link names: %q, %v", content, err)
	}
}

// Removing the workspace, as its run ends, deletes it whole, and every later use is refused.
func TestHarnessWorkspaceRemovedAtRunEnd(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	if _, err := workspace.WriteFile("work/draft.md", []byte("draft")); err != nil {
		t.Fatal(err)
	}
	hostPath := workspace.HostPath()
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(hostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the workspace stands after its run: %v", err)
	}
	if _, err := workspace.WriteFile("again.md", []byte("x")); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
		t.Fatalf("a write after removal: %v", err)
	}
	if _, _, err := workspace.ReadFile("work/draft.md", 1024); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
		t.Fatalf("a read after removal: %v", err)
	}
	if err := workspace.Remove(); err != nil {
		t.Fatalf("a second removal: %v", err)
	}
}

// A workspace may publish a file with a clock far from the disk clock.
// Moves keep the same identity and known digest, while even an in-place
// edit within the same second must invalidate that digest.
func TestHarnessWorkspaceRenameClock(t *testing.T) {
	clock := fixedClock{at: time.Unix(978307200, 0)}
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), Clock: clock, CapByteCount: 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Remove() })
	if _, err := workspace.WriteFile("start.md", []byte("first")); err != nil {
		t.Fatal(err)
	}
	initial := workspace.names.snapshot().paths["start.md"]
	if initial == nil || initial.info == nil || len(initial.digest) == 0 || initial.file.ChangedSeconds == initial.info.ModTime().Unix() {
		t.Fatal("expected a fresh publication on a clock distinct from the disk")
	}
	if err := workspace.root.Rename("start.md", "moved.md"); err != nil {
		t.Fatal(err)
	}
	// Reuse the old path with the same size and timestamp on a new inode.
	when := initial.info.ModTime()
	if err := workspace.root.WriteFile("start.md", []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.Chtimes("start.md", when, when); err != nil {
		t.Fatal(err)
	}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	paths := workspace.names.snapshot().paths
	if row := paths["start.md"]; row == nil || row.file.FileId == initial.file.FileId || len(row.digest) != 0 {
		t.Fatal("replacement inherited the original identity or digest")
	}
	moved := paths["moved.md"]
	if moved == nil || moved.file.FileId != initial.file.FileId || !bytes.Equal(moved.digest, initial.digest) || moved.file.ChangedSeconds != initial.file.ChangedSeconds {
		t.Fatal("rename across clocks lost the published file identity, digest or time")
	}
	if err := workspace.root.WriteFile("moved.md", []byte("third"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := when.Truncate(time.Second)
	if when.Nanosecond() < 500000000 {
		changed = changed.Add(750 * time.Millisecond)
	}
	if err := workspace.root.Chtimes("moved.md", changed, changed); err != nil {
		t.Fatal(err)
	}
	stat, err := workspace.root.Lstat("moved.md")
	if err != nil {
		t.Fatal(err)
	}
	if stat.ModTime().Equal(when) {
		// A filesystem with whole-second timestamps needs a larger step.
		changed = when.Add(2 * time.Second)
		if err := workspace.root.Chtimes("moved.md", changed, changed); err != nil {
			t.Fatal(err)
		}
	}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	edited := workspace.names.snapshot().paths["moved.md"]
	if edited == nil || edited.file.FileId != initial.file.FileId || len(edited.digest) != 0 || edited.file.ChangedSeconds != edited.info.ModTime().Unix() {
		t.Fatal("an edit lost its identity or kept stale metadata")
	}
}
