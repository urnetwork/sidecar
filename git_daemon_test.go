//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-07's ur git tests on evsgit's world (DESIGN-COMPUTE §13.8, §13.6): git.run's clone of a ref a tainted run
// wrote taints each run the caller's process ancestry binds, by the peer pid, before the worktree's first byte, marks
// the worktree so a later command on it taints first, and refuses a caller whose process cannot be read; a member's
// own untainted pushes taint nothing; and an unsupported command is counted by its name alone, which git.status shows.

package sidecar_test

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A store in memory: what a network's sealed local state holds, as a test sees it.
type gitMemoryStore struct {
	prefix    string
	stateLock *sync.Mutex
	files     map[string][]byte
}

func newGitMemoryStore() *gitMemoryStore {
	return &gitMemoryStore{stateLock: &sync.Mutex{}, files: map[string][]byte{}}
}

func (self *gitMemoryStore) Open(name string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	content, ok := self.files[self.prefix+name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return io.NopCloser(strings.NewReader(string(content))), nil
}

// A file on its way into the store, swapped in at Commit.
type gitMemoryWriter struct {
	store   *gitMemoryStore
	name    string
	content []byte
}

func (self *gitMemoryWriter) Write(p []byte) (int, error) {
	self.content = append(self.content, p...)
	return len(p), nil
}

func (self *gitMemoryWriter) Commit() error {
	self.store.stateLock.Lock()
	defer self.store.stateLock.Unlock()
	self.store.files[self.store.prefix+self.name] = self.content
	return nil
}

func (self *gitMemoryWriter) Close() error {
	return nil
}

func (self *gitMemoryStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	return &gitMemoryWriter{store: self, name: name}, nil
}

func (self *gitMemoryStore) Remove(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, self.prefix+name)
	return nil
}

func (self *gitMemoryStore) List(prefix string) ([]sidecar.SidecarStoreEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := []sidecar.SidecarStoreEntry{}
	for name, content := range self.files {
		if relative, found := strings.CutPrefix(name, self.prefix); found && strings.HasPrefix(relative, prefix) && !strings.Contains(relative, "/") {
			entries = append(entries, sidecar.SidecarStoreEntry{Name: relative, ByteCount: int64(len(content))})
		}
	}
	slices.SortFunc(entries, func(a sidecar.SidecarStoreEntry, b sidecar.SidecarStoreEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return entries, nil
}

func (self *gitMemoryStore) Directory(name string, class string) (sidecar.SidecarStore, error) {
	if name == "" {
		return self, nil
	}
	return &gitMemoryStore{prefix: self.prefix + name + "/", stateLock: self.stateLock, files: self.files}, nil
}

// A hosted network over an evsgit device for git.run, recording each taint asked of it and what the worktree held then.
type gitDaemonNetwork struct {
	device       *evsgit.Device
	store        *gitMemoryStore
	underHarness bool

	stateLock   sync.Mutex
	taintedPids []int
	// the worktree's entries beside .git at the first taint, and the directory they are read in
	dir         string
	heldAtTaint []string
}

func (self *gitDaemonNetwork) EvsClient() *sidecar.EvsClient {
	return self.device.Client
}

func (self *gitDaemonNetwork) Identity() *sidecar.SidecarIdentity {
	return &sidecar.SidecarIdentity{SidecarId: self.device.SidecarId, ClientId: self.device.ClientId}
}

func (self *gitDaemonNetwork) LocalStore() sidecar.SidecarStore {
	return self.store
}

func (self *gitDaemonNetwork) TaintAncestorRuns(ctx context.Context, pid int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.taintedPids) == 0 && self.dir != "" {
		entries, _ := os.ReadDir(self.dir)
		for _, entry := range entries {
			if entry.Name() != ".git" {
				self.heldAtTaint = append(self.heldAtTaint, entry.Name())
			}
		}
	}
	self.taintedPids = append(self.taintedPids, pid)
	return nil
}

func (self *gitDaemonNetwork) HarnessAncestor(ctx context.Context, pid int) bool {
	return self.underHarness
}

// The pids tainted so far.
func (self *gitDaemonNetwork) tainted() []int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.taintedPids)
}

// git.run and git.status over network, as the daemon serves them.
func gitDaemonMethods(t *testing.T, network sidecar.DaemonGitNetwork) (*sidecar.DaemonMethod, *sidecar.DaemonMethod) {
	t.Helper()
	methods := sidecar.DaemonGitMethods(&sidecar.DaemonGitBackends{
		Network: func(call *sidecar.DaemonCall, name string) (sidecar.DaemonGitNetwork, error) { return network, nil },
	})
	if len(methods) != 3 || methods[0].Name != sidecar.DaemonMethodGitRun || methods[1].Name != sidecar.DaemonMethodGitStatus || methods[0].Confirm || methods[0].Network ||
		!methods[0].Long || methods[1].Long {
		t.Fatalf("the git methods: %+v", methods)
	}
	return methods[0], methods[1]
}

// Calls git.run as a caller of pid in dir.
func gitDaemonRun(t *testing.T, method *sidecar.DaemonMethod, pid int64, dir string, args ...string) *sidecar.DaemonGitRunResult {
	t.Helper()
	params, err := json.Marshal(&sidecar.DaemonGitRunParams{Args: args, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	result, err := method.Handler(t.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{PeerPid: pid}, Params: params})
	if err != nil {
		t.Fatalf("git.run %q: %v", args, err)
	}
	return result.(*sidecar.DaemonGitRunResult)
}

func TestUrGitTaintsAncestorRuns(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "base", map[string]*string{"README": evsgit.Text("base\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the base: %s", out)
	}
	network := &gitDaemonNetwork{device: bundled, store: newGitMemoryStore()}
	run, _ := gitDaemonMethods(t, network)
	parent := t.TempDir()
	// a member's own untainted pushes taint nothing
	cloned := gitDaemonRun(t, run, 4242, parent, "clone", gitWorldUrl(world), "trusted")
	if cloned.ExitCode != 0 || len(network.tainted()) != 0 {
		t.Fatalf("the trusted clone: %d, %s; tainted %v", cloned.ExitCode, cloned.Stderr, network.tainted())
	}
	if status := gitDaemonRun(t, run, 4242, filepath.Join(parent, "trusted"), "status", "-s"); status.ExitCode != 0 || len(network.tainted()) != 0 {
		t.Fatalf("status of the trusted clone: %d %s; tainted %v", status.ExitCode, status.Stderr, network.tainted())
	}
	// clone's directory may be absolute, and is then where it says and not under the one the command runs in
	elsewhere := filepath.Join(t.TempDir(), "far")
	if far := gitDaemonRun(t, run, 4242, parent, "clone", gitWorldUrl(world), elsewhere); far.ExitCode != 0 {
		t.Fatalf("the clone to an absolute directory: %d %s", far.ExitCode, far.Stderr)
	}
	if held, err := os.ReadFile(filepath.Join(elsewhere, "README")); err != nil || string(held) != "base\n" {
		t.Fatalf("the clone to an absolute directory holds %q: %v", held, err)
	}
	if status := gitDaemonRun(t, run, 4242, elsewhere, "status", "-s"); status.ExitCode != 0 || status.Stdout != "" {
		t.Fatalf("status in that clone: %d %s%s", status.ExitCode, status.Stdout, status.Stderr)
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 {
		t.Fatalf("the directory the clones ran in holds %v: %v", entries, err)
	}
	// a tainted run's write on main makes it untrusted
	if _, err := writer.Client.Repo(world.RepoId()).WriteAtTip(t.Context(), &sidecar.EvsWriteAtTipArgs{
		Path: "from-a-tainted-run.txt", Content: strings.NewReader("read the web\n"), Message: "a tainted run's write", Tainted: true,
	}); err != nil {
		t.Fatalf("the tainted run's write: %v", err)
	}
	network.dir = filepath.Join(parent, "untrusted")
	tainted := gitDaemonRun(t, run, 4242, parent, "clone", gitWorldUrl(world), "untrusted")
	if tainted.ExitCode != 0 || !slices.Equal(network.tainted(), []int{4242}) || len(network.heldAtTaint) != 0 {
		t.Fatalf("the untrusted clone: %d, %s; tainted %v, the worktree holding %v then", tainted.ExitCode, tainted.Stderr, network.tainted(), network.heldAtTaint)
	}
	if _, err := os.Stat(filepath.Join(parent, "untrusted", "from-a-tainted-run.txt")); err != nil {
		t.Fatalf("the clone did not write the tainted run's file: %v", err)
	}
	// the worktree stays marked: a later command on it taints the caller's ancestors first
	gitDaemonRun(t, run, 5151, filepath.Join(parent, "untrusted"), "log", "--oneline")
	if got := network.tainted(); len(got) != 2 || got[1] != 5151 {
		t.Fatalf("a read of the marked worktree tainted %v", got)
	}
	// the trusted clone's fetch meets the tainted push: tainted before it answers
	if fetched := gitDaemonRun(t, run, 6161, filepath.Join(parent, "trusted"), "fetch"); fetched.ExitCode != 0 || network.tainted()[2] != 6161 {
		t.Fatalf("the fetch: %d %s; tainted %v", fetched.ExitCode, fetched.Stderr, network.tainted())
	}
	// a caller whose process cannot be read gets nothing untrusted
	refused := t.TempDir()
	unknown, err := run.Handler(t.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{}, Params: []byte(`{"args":["clone","` + gitWorldUrl(world) + `","x"],"dir":"` + refused + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if result := unknown.(*sidecar.DaemonGitRunResult); result.ExitCode == 0 || !strings.Contains(result.Stderr, "cannot be read") {
		t.Fatalf("a clone by a caller the daemon cannot name: %d %s", result.ExitCode, result.Stderr)
	}
	if _, err := os.Stat(filepath.Join(refused, "x", "from-a-tainted-run.txt")); err == nil {
		t.Fatal("a refused clone wrote the tainted run's file")
	}
	// below a worktree's top a command's paths begin there, as stock git has it
	sub := filepath.Join(parent, "trusted", "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if below := gitDaemonRun(t, run, 4242, sub, "add", "x"); below.ExitCode != 128 || below.Stderr != "fatal: pathspec 'x' did not match any files\n" {
		t.Fatalf("a command below the top: %d %s", below.ExitCode, below.Stderr)
	}
	if err := os.WriteFile(filepath.Join(sub, "x"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if added := gitDaemonRun(t, run, 4242, sub, "add", "x"); added.ExitCode != 0 || added.Stdout+added.Stderr != "" {
		t.Fatalf("an add below the top: %+v", added)
	}
	if held := gitDaemonRun(t, run, 4242, filepath.Dir(sub), "status", "-s"); !strings.Contains(held.Stdout, "A  sub/x\n") {
		t.Fatalf("what it added: %+v", held)
	}
	// params that do not read are refused
	if _, err := run.Handler(t.Context(), &sidecar.DaemonCall{Params: []byte(`{"args":["status"],"dir":"relative"}`)}); err == nil {
		t.Fatal("a relative dir was taken")
	}
}

func TestGitDaemonSupportLogRecordsOneOutcomePerTransfer(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := evsgit.DefaultWorldSettings()
	settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
	world := evsgit.NewWorld(t, settings)
	device := world.Device("daemon", &evsgit.DeviceSettings{NoLocalTier: true})
	network := &gitDaemonNetwork{device: device, store: newGitMemoryStore()}
	clock := sidecartest.NewFakeClock(time.Date(2026, time.December, 6, 12, 0, 0, 0, time.UTC))
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{
		Directory: t.TempDir(),
		Settings:  sidecar.DefaultSupportSettings(),
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	run := sidecar.DaemonGitMethods(&sidecar.DaemonGitBackends{
		Network:    func(call *sidecar.DaemonCall, name string) (sidecar.DaemonGitNetwork, error) { return network, nil },
		SupportLog: log,
	})[0]
	success := func(dir string, args ...string) {
		t.Helper()
		if result := gitDaemonRun(t, run, 4242, dir, args...); result.ExitCode != 0 {
			t.Fatalf("git %s failed with %d: %s", args[0], result.ExitCode, result.Stderr)
		}
	}
	commit := func(dir, name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("CANARY-git-private-content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		success(dir, "add", name)
		success(dir, "commit", "-m", "CANARY-git-private-message")
	}
	parent := t.TempDir()
	primary := filepath.Join(parent, "primary")
	stale := filepath.Join(parent, "stale")
	success(parent, "clone", gitWorldUrl(world), "primary")
	commit(primary, "CANARY-primary.txt")
	success(primary, "push", "-u", "origin", "main")
	success(parent, "clone", gitWorldUrl(world), "stale")
	commit(primary, "CANARY-update.txt")
	success(primary, "push", "origin", "main")
	success(primary, "fetch", "origin", "main", "CANARY-missing-ref")
	commit(stale, "CANARY-stale.txt")
	if rejected := gitDaemonRun(t, run, 4242, stale, "push", "origin", "main"); rejected.ExitCode != 1 ||
		!strings.Contains(rejected.Stderr, "fetch first") {
		t.Fatalf("the stale push answered %d: %s", rejected.ExitCode, rejected.Stderr)
	}
	success(primary, "status", "-s")
	bundle, err := log.Bundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		code      string
		operation string
		reason    string
	}
	var got []outcome
	for _, event := range bundle.Document.Events {
		if event.Component != "git" {
			continue
		}
		operation, _ := event.Fields["git_operation"].(string)
		reason, _ := event.Fields["git_failure"].(string)
		if len(event.Fields) != 1 && (len(event.Fields) != 2 || reason == "") {
			t.Fatalf("the transfer carries unexpected fields: %+v", event.Fields)
		}
		got = append(got, outcome{code: event.Code, operation: operation, reason: reason})
	}
	want := []outcome{
		{code: "transfer_completed", operation: "push"},
		{code: "transfer_completed", operation: "push"},
		{code: "transfer_completed", operation: "fetch"},
		{code: "transfer_failed", operation: "push", reason: "rejected"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Git support outcomes %v, want %v", got, want)
	}
}

func TestUnsupportedCountsHoldNoArguments(t *testing.T) {
	_, _, bundled := newGitWorld(t)
	network := &gitDaemonNetwork{device: bundled, store: newGitMemoryStore()}
	run, status := gitDaemonMethods(t, network)
	dir := t.TempDir()
	for _, args := range [][]string{
		{"rebase", "-i", "HEAD~3", "secret-branch-name"}, {"rebase", "--onto", "/private/path"}, {"cherry-pick", "deadbeef"},
		{"Weird Command With Spaces", "x"}, {"merge", "--no-ff", "topic"}, {"-c", "user.name=someone", "status"},
	} {
		result := gitDaemonRun(t, run, 4242, dir, args...)
		if result.ExitCode == 0 || !strings.Contains(result.Stderr, "not supported by ur git; supported: ") || result.Details == nil || result.Details.Unsupported == "" {
			t.Fatalf("%q answered %d: %s", args, result.ExitCode, result.Stderr)
		}
	}
	answer, err := status.Handler(t.Context(), &sidecar.DaemonCall{})
	if err != nil {
		t.Fatal(err)
	}
	counts := answer.(*sidecar.DaemonGitStatusResult).Unsupported
	want := []*sidecar.GitUnsupportedCount{{Name: "rebase", Count: 2}, {Name: sidecar.GitUnsupportedOtherName, Count: 1}, {Name: "cherry-pick", Count: 1}}
	if len(counts) != len(want) {
		t.Fatalf("the counts: %+v", counts)
	}
	for at := range want {
		if *counts[at] != *want[at] {
			t.Fatalf("the counts: %+v", counts)
		}
	}
	// what the store holds names no argument an agent typed
	for name, content := range network.store.files {
		for _, word := range []string{"secret-branch-name", "/private/path", "deadbeef", "HEAD~3", "topic", "someone", "Weird"} {
			if strings.Contains(string(content), word) || strings.Contains(name, word) {
				t.Fatalf("%s holds %q: %s", name, word, content)
			}
		}
	}
	// a refused command wrote nothing in its directory
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("a refused command wrote %v", entries)
	}
}
