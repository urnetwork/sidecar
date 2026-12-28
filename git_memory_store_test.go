//go:build !ios_extension && !sidecar_http && !js && !windows

// An outside host's repository in the memory of ur.io's page Worker (git_memory_store.go), over a git server of the test's
// own. The Worker's build runs no test here, so the worktree is opened as the tool opens it there.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The person's outside hosts as a page has them: with no store of the device's.
type testGitHostPage struct {
	*testGitHostPerson
}

// See gitHostSource.
func (self *testGitHostPage) Place(address *GitHostAddress) gitStorePlace { return nil }

// One agent on the page: its workspace, its run and the person who answers its cards.
type testGitPageAgent struct {
	t         *testing.T
	person    *testGitHostPerson
	source    *testGitHostSource
	run       *HarnessRun
	workspace *harnessMemoryWorkspace
	settings  *GitSettings
}

func newTestGitPageAgent(t *testing.T) *testGitPageAgent {
	t.Helper()
	world, person, source := newTestGitHostTool(t)
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: DefaultHarnessSettings().WorkspaceBrowserByteCount})
	t.Cleanup(func() { workspace.Remove() })
	return &testGitPageAgent{t: t, person: person, source: source, run: world.run, workspace: workspace, settings: DefaultGitSettings()}
}

// Runs one command in the worktree at name, as GitTool.Execute does, answering its exit status and its text.
func (self *testGitPageAgent) git(name string, argv ...string) (int, string) {
	self.t.Helper()
	tree, err := newGitMemoryWorkspace(self.workspace, name)
	if err != nil {
		self.t.Fatal(err)
	}
	call := &gitHostCall{gitHostAgentRun: self.run, source: &testGitHostPage{testGitHostPerson: self.person}, place: gitOwnHostStore(tree), directory: tree.directory(),
		mark: func() error { return gitMarkUntrusted(tree) }}
	person, _ := testGitPerson(self.t.Context())
	result := GitRun(self.t.Context(), &GitRunArgs{FileSystem: tree, Dir: name, Settings: self.settings, Args: argv, connectHost: call.connect, pushHost: call.push,
		Committer: &GitCommitter{ClientId: NewId(), Name: "agent one", Person: person}})
	return result.ExitCode, result.Stdout + result.Stderr
}

// Runs a command that has to end well.
func (self *testGitPageAgent) must(name string, argv ...string) string {
	self.t.Helper()
	exitCode, text := self.git(name, argv...)
	if exitCode != 0 {
		self.t.Fatalf("git %q: %d %s", argv, exitCode, text)
	}
	return text
}

func (self *testGitPageAgent) write(name string, content string) {
	self.t.Helper()
	if _, err := self.workspace.WriteFile(name, []byte(content)); err != nil {
		self.t.Fatal(err)
	}
}

// An agent in the browser clones a repository of the person's list, commits as the person and pushes with their yes. What it
// has not pushed is said to be lost with the tab, and nothing is once it is pushed.
func TestGitPageOutsideHost(t *testing.T) {
	agent := newTestGitPageAgent(t)
	agent.must("app", "clone", "git@code.example:acme/app.git", ".")
	if !agent.run.Tainted() || len(agent.person.cards) != 0 {
		t.Fatalf("tainted %v, %d cards", agent.run.Tainted(), len(agent.person.cards))
	}
	if content, _, err := agent.workspace.ReadFile("app/README.md", 100); err != nil || string(content) != "one\n" {
		t.Fatalf("%q %v", content, err)
	}
	testMemoryWork(t, agent.workspace, nil, 0)
	agent.write("app/README.md", "two\n")
	testMemoryWork(t, agent.workspace, []string{"app/README.md"}, 0)
	agent.must("app", "commit", "-am", "Second")
	testMemoryWork(t, agent.workspace, nil, 1)

	agent.person.says = func(SidecarActionKind, string) bool { return false }
	if exitCode, text := agent.git("app", "push"); exitCode == 0 {
		t.Fatalf("pushed against the person's word: %s", text)
	}
	hosted := filepath.Join(agent.person.world.server.root, "acme/app.git")
	if subject := gitStock(t, hosted, "log", "-1", "--format=%s", "main"); subject != "First\n" {
		t.Fatalf("the host has %q", subject)
	}
	testMemoryWork(t, agent.workspace, nil, 1)

	agent.person.says = func(SidecarActionKind, string) bool { return true }
	agent.person.ended = nil
	agent.must("app", "push")
	if len(agent.person.cards) != 2 || !strings.HasPrefix(agent.person.cards[1], "Push to a git host\n") || !strings.Contains(agent.person.cards[1], "Second") {
		t.Errorf("%q", agent.person.cards)
	}
	if log := gitStock(t, hosted, "log", "-1", "--format=%an <%ae> %s", "main"); log != "Ada <ada@people.example> Second\n" {
		t.Errorf("%q", log)
	}
	testMemoryWork(t, agent.workspace, nil, 0)

	// what others pushed meanwhile comes into the same store, seen by the next command
	gitStock(t, agent.source.dir, "pull", "-q", hosted, "main")
	agent.source.write("more.txt", "three\n")
	agent.source.commit("Third")
	gitStock(t, hosted, "fetch", "-q", agent.source.dir, "main:main")
	agent.must("app", "pull")
	if content, _, err := agent.workspace.ReadFile("app/more.txt", 100); err != nil || string(content) != "three\n" {
		t.Errorf("%q %v", content, err)
	}
	if text := agent.must("app", "log", "--format=%s"); text != "Third\nSecond\nFirst\n" {
		t.Errorf("%q", text)
	}
	testMemoryWork(t, agent.workspace, nil, 0)
}

// A repository that isn't on the person's list is asked about on the page as anywhere, and nothing of it comes before.
func TestGitPageOutsideHostAsks(t *testing.T) {
	agent := newTestGitPageAgent(t)
	agent.person.says = func(SidecarActionKind, string) bool { return false }
	if exitCode, text := agent.git("private", "clone", "git@code.example:acme/private.git", "."); exitCode == 0 || len(agent.person.cards) != 1 {
		t.Fatalf("%d cards, %s", len(agent.person.cards), text)
	}
	if _, _, err := agent.workspace.ReadFile("private/README.md", 100); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file of a repository the person refused: %v", err)
	}
}

// What the host sent is one worktree's: no file tool of the agent names it, another worktree has a store of its own, and all
// of it goes with the workspace. A worktree that would pass the workspace's cap is refused.
func TestGitPageOutsideHostStore(t *testing.T) {
	agent := newTestGitPageAgent(t)
	agent.must("app", "clone", "git@code.example:acme/app.git", ".")
	stores := func() []string {
		held := []string{}
		for name, entry := range agent.workspace.entries {
			if entry.directory && strings.HasSuffix(name, "/"+gitMemoryStoreName) {
				held = append(held, name)
			}
		}
		slices.Sort(held)
		return held
	}
	if held := stores(); !slices.Equal(held, []string{"app/.git/ur/own-store"}) {
		t.Fatalf("%q", held)
	}
	if _, _, err := agent.workspace.ReadFile("app/"+gitMemoryStoreName+"/HEAD", 100); !errors.Is(err, ErrHarnessWorkspacePath) {
		t.Errorf("the store is a file of the agent's: %v", err)
	}
	if _, err := agent.workspace.WriteFile("app/"+gitMemoryStoreName+"/HEAD", []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) {
		t.Errorf("the agent writes into the store: %v", err)
	}
	agent.must("again", "clone", "git@code.example:acme/app.git", ".")
	if held := stores(); len(held) != 2 {
		t.Errorf("%q", held)
	}
	other, err := newGitMemoryWorkspace(newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 4096}), "app")
	if err != nil {
		t.Fatal(err)
	}
	if own, err := newGitMemoryWorkspace(agent.workspace, "app"); err != nil || own.directory() == other.directory() {
		t.Errorf("two agents' folders are one to a clone: %s, %v", other.directory(), err)
	}
	if len(agent.workspace.stores.files) != 0 || len(agent.workspace.stores.locks) != 0 {
		t.Errorf("%d files and %d locks stay after the commands", len(agent.workspace.stores.files), len(agent.workspace.stores.locks))
	}

	used, err := agent.workspace.Usage()
	if err != nil {
		t.Fatal(err)
	}
	agent.write("filler", strings.Repeat("x", int(agent.workspace.CapByteCount()-used)-2048))
	if exitCode, text := agent.git("third", "clone", "git@code.example:acme/app.git", "."); exitCode == 0 {
		t.Errorf("a clone past the workspace's cap: %s", text)
	}
	if used, err := agent.workspace.Usage(); err != nil || agent.workspace.CapByteCount() < used {
		t.Errorf("%d bytes held of %d, %v", used, agent.workspace.CapByteCount(), err)
	}
}

// A store's file is read while it is written, cut and written over at any place, and every byte counts against the cap.
func TestGitMemoryStoreFile(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 4096})
	tree, err := newGitMemoryWorkspace(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	place := tree.hostStorePlace().(*gitMemoryStorePlace)
	host := place.host()
	if stands, err := place.stands(); err != nil || stands {
		t.Fatalf("a store that nobody made: %v %v", stands, err)
	}
	if err := host.MkdirAll("objects/pack", 0o700); err != nil {
		t.Fatal(err)
	}
	before, err := workspace.Usage()
	if err != nil {
		t.Fatal(err)
	}
	made, err := host.Create("objects/pack/spool", 0o600, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.Create("objects/pack/spool", 0o600, true); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a file made twice: %v", err)
	}
	spool := made.(gitSpoolFile)
	opened, err := host.Open("objects/pack/spool")
	if err != nil {
		t.Fatal(err)
	}
	reader := opened.(gitPackFile)
	holds := func(want string) {
		t.Helper()
		content, err := io.ReadAll(io.NewSectionReader(reader, 0, 1<<20))
		if err != nil || !bytes.Equal(content, []byte(want)) {
			t.Fatalf("%q %v, want %q", content, err, want)
		}
		if info, err := reader.Stat(); err != nil || info.Size() != int64(len(want)) {
			t.Fatalf("a size of %d, %v", info.Size(), err)
		}
		if used, err := workspace.Usage(); err != nil || used != before+int64(len("repo/"+gitMemoryStoreName+"/objects/pack/spool"))+int64(len(want)) {
			t.Fatalf("%d bytes held, %v", used, err)
		}
	}
	writeAt := func(content string, offset int64) {
		t.Helper()
		if n, err := spool.WriteAt([]byte(content), offset); err != nil || n != len(content) {
			t.Fatal(n, err)
		}
	}
	holds("")
	writeAt("first ", 0)
	writeAt("second", 6)
	holds("first second")
	writeAt("FIRST", 0)
	holds("FIRST second")
	if err := spool.Truncate(0); err != nil {
		t.Fatal(err)
	}
	holds("")
	writeAt("x", 3)
	holds("\x00\x00\x00x")
	if _, err := spool.WriteAt(make([]byte, 4096), 1); !errors.Is(err, ErrGitWorkspaceFull) {
		t.Errorf("past the cap: %v", err)
	}
	if _, err := spool.WriteAt([]byte("x"), 1<<40); !errors.Is(err, ErrGitWorkspaceFull) {
		t.Errorf("far past the cap: %v", err)
	}
	if err := spool.Truncate(1 << 40); !errors.Is(err, ErrGitWorkspaceFull) {
		t.Errorf("stretched past the cap: %v", err)
	}
	holds("\x00\x00\x00x")
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.WriteAt([]byte("y"), 0); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("a closed file is written: %v", err)
	}
	holds("\x00\x00\x00x")
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
		t.Errorf("read after the run: %v", err)
	}
}

// Many hold a store's lock shared or one alone, in whatever order they ask, and a file's close lets it go.
func TestGitMemoryStoreLock(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 4096})
	defer workspace.Remove()
	tree, err := newGitMemoryWorkspace(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	host := tree.hostStorePlace().(*gitMemoryStorePlace).host()
	if err := host.MkdirAll("ur", 0o700); err != nil {
		t.Fatal(err)
	}
	open := func() GitFile {
		t.Helper()
		file, err := host.Create("ur/lock", 0o600, false)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	lock := func(file GitFile, exclusive bool, want bool) {
		t.Helper()
		if locked, err := host.lockFile(file, exclusive); err != nil || locked != want {
			t.Fatalf("exclusive %v: locked %v, %v", exclusive, locked, err)
		}
	}
	first, second, third := open(), open(), open()
	lock(first, false, true)
	lock(second, false, true)
	lock(third, true, false)
	first.Close()
	lock(third, true, false)
	second.Close()
	second.Close()
	lock(third, true, true)
	fourth := open()
	lock(fourth, false, false)
	lock(fourth, true, false)
	lock(third, false, true)
	lock(fourth, false, true)
	third.Close()
	fourth.Close()
	if len(workspace.stores.locks) != 0 {
		t.Errorf("%d locks stay", len(workspace.stores.locks))
	}
	if _, err := host.lockFile(fourth, false); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("a closed file is locked: %v", err)
	}
}
