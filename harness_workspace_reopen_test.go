//go:build !ios_extension && !sidecar_http && !js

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

	"github.com/urnetwork/sidecar/protocol"
)

// One installation's Harness over its starts: what stands between them is its registry, its record and the directory
// its workspaces are in.
type testHarnessStarts struct {
	t        *testing.T
	world    *harnessTestWorld
	openRuns *harnessStoreOpenRuns
	parent   string
	owners   *harnessWorkspaceOwners
	left     bool
	// Where it is set, the installation says both.
	device *Sidecar
	// Called with the next start before it opens a run, nil for nothing.
	prepare func(harness *Harness)
}

func newTestHarnessStarts(t *testing.T) *testHarnessStarts {
	store := newTestAgentsStore()
	owner := harnessWorkspaceOwner{Instance: "installation", Network: "network", Device: "device"}
	return &testHarnessStarts{
		t: t, openRuns: &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}, parent: t.TempDir(),
		owners: &harnessWorkspaceOwners{owner: owner, networks: map[string]bool{owner.Network: true, "another network": true},
			kept: map[string]bool{}, erased: map[string]bool{}},
	}
}

func (self *testHarnessStarts) args() *HarnessArgs {
	args := &HarnessArgs{OpenRuns: self.openRuns, WorkspaceParent: self.parent, Left: func() bool { return self.left },
		WorkspaceOwners: func() *harnessWorkspaceOwners { return self.owners }}
	if self.device != nil {
		args.Left, args.WorkspaceOwners = self.device.leftNetwork, self.device.workspaceOwners
	}
	return args
}

// Goes on over world's Harness as the first start.
func (self *testHarnessStarts) first(world *harnessTestWorld) {
	self.world = world
	world.harness.runReader = &harnessTestRunReader{journal: world.journal}
}

// Leaves what harness has open as a killed app does: nothing saved, removed or unregistered, and no lock held.
func (self *testHarnessStarts) kill(harness *Harness) {
	self.t.Helper()
	for _, agent := range harness.Agents() {
		if err := agent.(*harnessAgent).workspace.closeWorkspace(false); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The next start: what it reopened, and the first error among those it could not.
func (self *testHarnessStarts) next() (*Harness, []HarnessAgent, error) {
	self.t.Helper()
	args, before := self.args(), self.world.harness
	args.Router, args.Journal, args.Skill, args.Runs, args.Clock = self.world.router, self.world.journal, self.world.skill, self.world.runs, self.world.clock
	args.Tools, args.TurnHooks, args.RunBudgets = map[string]*HarnessToolSpec{}, map[string]HarnessTurnHook{}, self.world.runBudgets
	args.RunReader = before.runReader
	harness, err := NewHarness(args)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(harness.Close)
	harness.reviewSettings, harness.tools, harness.network = before.reviewSettings, before.tools, before.network
	if self.prepare != nil {
		self.prepare(harness)
	}
	reopened, err := harness.Reopen(context.Background())
	return harness, reopened, err
}

// The folder each registered run names, by the run.
func (self *testHarnessStarts) registered() map[Id]string {
	self.t.Helper()
	runs, err := self.openRuns.List()
	if err != nil {
		self.t.Fatal(err)
	}
	folders := map[Id]string{}
	for _, run := range runs {
		folders[run.RunId] = run.Workspace
	}
	return folders
}

// How many messages of the last call say text.
func (self *testHarnessStarts) heard(text string) int {
	requests := self.world.router.made()
	count := 0
	for _, message := range requests[len(requests)-1].Messages {
		count += strings.Count(message.Text(), text)
	}
	return count
}

// Whether something stands under name in the workspaces' directory.
func (self *testHarnessStarts) stands(name string) bool {
	self.t.Helper()
	_, err := os.Lstat(filepath.Join(self.parent, name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		self.t.Fatal(err)
	}
	return err == nil
}

// A folder with that owner's lock file, which a process that is gone left.
func (self *testHarnessStarts) leftover(owner harnessWorkspaceOwner) string {
	self.t.Helper()
	hostPath, lock, err := makeHarnessFolder(self.parent, owner)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := lock.release(); err != nil {
		self.t.Fatal(err)
	}
	return filepath.Base(hostPath)
}

// A leftover holding a repository with a commit that stands nowhere else.
func (self *testHarnessStarts) unsaved(owner harnessWorkspaceOwner) string {
	self.t.Helper()
	name, remote := self.leftover(owner), self.t.TempDir()
	work := filepath.Join(self.parent, name, "work")
	gitStock(self.t, remote, "init", "-q", "--bare", ".")
	gitStock(self.t, self.parent, "clone", "-q", remote, work)
	gitStock(self.t, work, "-c", "user.name=fixture", "-c", "user.email=fixture@example.com", "commit", "-q", "--allow-empty", "-m", "Only here")
	return name
}

// Holds a folder as a process that works in it does, until what it answers is called.
func (self *testHarnessStarts) hold(name string) func() {
	self.t.Helper()
	parent, err := os.OpenRoot(self.parent)
	if err != nil {
		self.t.Fatal(err)
	}
	defer parent.Close()
	lock, err := lockHarnessFolder(parent, name)
	if err != nil {
		self.t.Fatal(err)
	}
	return func() { lock.release() }
}

// Marks a folder as on its way out, as an app that ended while it was being removed leaves it.
func (self *testHarnessStarts) goes(name string) {
	self.t.Helper()
	parent, err := os.OpenRoot(self.parent)
	if err != nil {
		self.t.Fatal(err)
	}
	defer parent.Close()
	lock, err := lockHarnessFolder(parent, name)
	if err != nil {
		self.t.Fatal(err)
	}
	if err := errors.Join(lock.read(), lock.goes(), lock.release()); err != nil {
		self.t.Fatal(err)
	}
}

// The commit of an unsaved leftover is still there.
func (self *testHarnessStarts) holdsItsCommit(name string) {
	self.t.Helper()
	if !self.stands(name) || !self.stands(name+harnessWorkspaceLockSuffix) {
		self.t.Errorf("%s went with what wasn't saved in it", name)
		return
	}
	if subject := gitStock(self.t, filepath.Join(self.parent, name, "work"), "log", "-1", "--format=%s"); strings.TrimSpace(subject) != "Only here" {
		self.t.Errorf("the unsaved commit in %s: %q", name, subject)
	}
}

// The app is killed with a commit that isn't pushed. The session comes back in its folder, hears so, and pushes that
// commit; another device then has it.
func TestHarnessUnpushedCommitOutlivesTheApp(t *testing.T) {
	starts := newTestHarnessStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Kept over a kill.\n", "Add the note")
	folder := starts.registered()[device.agent.Run().Id()]
	if !harnessWorkspaceFolderName(folder) || !starts.stands(folder) {
		t.Fatalf("the open run names %q", folder)
	}
	starts.kill(device.world.harness)

	_, reopened, err := starts.next()
	if err != nil || len(reopened) != 1 || reopened[0].Id() != device.agent.Id() {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	device.agent, device.log = reopened[0], harnessCollect(t, reopened[0])
	events := device.prompt("Push it.", testHarnessGitCall(t, "push", "-C", "work", "push"))
	device.answered(events, "push", "  main -> main\n")
	if count := starts.heard(harnessWorkspaceStandsNote); count != 1 {
		t.Errorf("the agent heard %d times that its files are there", count)
	}
	device.clonedElsewhere("Kept over a kill.\n", "Add the note")
	if name := starts.registered()[device.agent.Run().Id()]; name != folder {
		t.Errorf("the run names %q after it came back to %q", name, folder)
	}

	device.agent.Close()
	if starts.stands(folder) || starts.stands(folder+harnessWorkspaceLockSuffix) || len(starts.registered()) != 0 {
		t.Error("something of a closed session stayed")
	}
}

// A folder that is gone, or that something else stands in the place of, is replaced by an empty one, which the record
// names from then on. The agent hears that its files are gone, and what a link points to isn't touched.
func TestHarnessReopenedWithoutItsFolder(t *testing.T) {
	starts := newTestHarnessStarts(t)
	starts.first(newHarnessTestWorld(t, nil, nil, starts.args()))
	agents := map[string]*harnessAgent{}
	for _, name := range []string{"removed", "linked"} {
		agents[name] = starts.world.agent(t, &HarnessAgentSpec{Name: name}).(*harnessAgent)
	}
	starts.kill(starts.world.harness)
	elsewhere := t.TempDir()
	if err := os.WriteFile(filepath.Join(elsewhere, "file.txt"), []byte("somebody's"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, agent := range agents {
		if err := os.RemoveAll(agent.workspace.HostPath()); err != nil {
			t.Fatal(err)
		}
	}
	link := agents["linked"].workspace.HostPath()
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Skipf("no links here: %v", err)
	}

	_, reopened, err := starts.next()
	if err != nil || len(reopened) != 2 {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	for _, agent := range reopened {
		workspace := agent.(*harnessAgent).workspace
		if !workspace.empty() || filepath.Dir(workspace.HostPath()) != starts.parent || starts.registered()[agent.Run().Id()] != workspace.folderName() {
			t.Errorf("%s goes on in %s, and its record names %q", agent.Name(), workspace.HostPath(), starts.registered()[agent.Run().Id()])
		}
		starts.world.router.script(harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "Go on.")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if count := starts.heard(harnessWorkspaceGoneNote); count != 1 {
			t.Errorf("%s heard %d times that its files are gone", agent.Name(), count)
		}
	}
	if target, err := os.Readlink(link); err != nil || target != elsewhere {
		t.Errorf("the link: %q, %v", target, err)
	}
	if content, err := os.ReadFile(filepath.Join(elsewhere, "file.txt")); err != nil || string(content) != "somebody's" {
		t.Errorf("what the link points to: %q, %v", content, err)
	}
}

// The app ends while the folder of a session that somebody closed is being removed. The session is over, and what is left of
// its folder goes: on half a folder it would save the files that are gone as deleted.
func TestHarnessClosedAsTheAppEnded(t *testing.T) {
	starts := newTestHarnessStarts(t)
	starts.first(newHarnessTestWorld(t, nil, nil, starts.args()))
	agents := map[string]*harnessAgent{}
	for _, name := range []string{"half", "but for its lock file", "open"} {
		agent := starts.world.agent(t, &HarnessAgentSpec{Name: name}).(*harnessAgent)
		agents[name] = agent
		for _, file := range []string{"first.txt", "second.txt"} {
			if err := os.WriteFile(filepath.Join(agent.workspace.HostPath(), file), []byte(file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	half, gone := agents["half"].workspace, agents["but for its lock file"].workspace
	if err := errors.Join(half.lock.goes(), gone.lock.goes()); err != nil {
		t.Fatal(err)
	}
	starts.kill(starts.world.harness)
	if err := errors.Join(os.Remove(filepath.Join(half.HostPath(), "first.txt")), os.RemoveAll(gone.HostPath())); err != nil {
		t.Fatal(err)
	}

	_, reopened, err := starts.next()
	open := agents["open"]
	if err != nil || len(reopened) != 1 || reopened[0].Id() != open.id {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	if registered := starts.registered(); len(registered) != 1 || registered[open.run.Id()] != open.workspace.folderName() {
		t.Errorf("registered: %v", registered)
	}
	for name, agent := range agents {
		folder := agent.workspace.folderName()
		if stands := starts.stands(folder) || starts.stands(folder+harnessWorkspaceLockSuffix); stands != (agent == open) {
			t.Errorf("%s: stands %v", name, stands)
		}
	}
}

// A child that worked in its parent's workspace does so again, whether the folder stood or not, and the folder goes
// with the last of them.
func TestHarnessReopenedSharingAWorkspace(t *testing.T) {
	for _, stood := range []bool{true, false} {
		starts := newTestHarnessStarts(t)
		starts.first(newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), starts.args()))
		parent := starts.world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		if _, err := starts.world.harness.launch(context.Background(), parent.id, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Workspace: "shared"}); err != nil {
			t.Fatal(err)
		}
		if _, err := parent.workspace.WriteFile("notes", []byte("draft")); err != nil {
			t.Fatal(err)
		}
		starts.kill(starts.world.harness)
		if !stood {
			if err := os.RemoveAll(parent.workspace.HostPath()); err != nil {
				t.Fatal(err)
			}
		}
		_, reopened, err := starts.next()
		if err != nil || len(reopened) != 2 {
			t.Fatalf("reopened %d: %v", len(reopened), err)
		}
		lead, helper := reopened[0].(*harnessAgent), reopened[1].(*harnessAgent)
		if lead.name != "lead" || lead.workspaceRef != helper.workspaceRef {
			t.Fatalf("stood %v: %s and %s don't share a workspace", stood, lead.name, helper.name)
		}
		if lead.workspace.empty() == stood {
			t.Errorf("stood %v: the files", stood)
		}
		folder := lead.workspace.folderName()
		for runId, name := range starts.registered() {
			if name != folder {
				t.Errorf("stood %v: run %s names %q", stood, runId, name)
			}
		}
		lead.Close()
		if !starts.stands(folder) {
			t.Errorf("stood %v: the folder went from under the helper", stood)
		}
		helper.Close()
		if starts.stands(folder) {
			t.Errorf("stood %v: the folder stayed after both", stood)
		}
	}
}

// A second process beside a running one takes nothing of its: neither the sessions, which stay registered, nor their
// folders.
func TestHarnessBesideARunningOne(t *testing.T) {
	starts := newTestHarnessStarts(t)
	starts.first(newHarnessTestWorld(t, nil, nil, starts.args()))
	running := starts.world.agent(t, &HarnessAgentSpec{Name: "running"}).(*harnessAgent)
	if _, err := running.workspace.WriteFile("notes", []byte("draft")); err != nil {
		t.Fatal(err)
	}
	// a folder whose run isn't registered yet, as while an agent starts
	workspace, err := newHarnessWorkspace(starts.world.harness.workspaceArgs())
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Remove()
	_, reopened, err := starts.next()
	if len(reopened) != 0 || !errors.Is(err, errHarnessFolderHeld) {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	if !starts.stands(workspace.folderName()) || starts.registered()[running.run.Id()] != running.workspace.folderName() {
		t.Error("the running Harness lost something")
	}
	if content, _, err := running.workspace.ReadFile("notes", 100); err != nil || string(content) != "draft" {
		t.Errorf("the running session's file: %q, %v", content, err)
	}
}

// The network of a Harness whose device holds outside repositories' stores.
type testHarnessStoreNetwork struct {
	harnessDesignNetwork
	client *EvsClient
}

func (self *testHarnessStoreNetwork) leaveGitHostStores(ctx context.Context) {
	self.client.leaveGitHostStores(ctx)
}

// The next start removes what sessions that are over left, and the outside repository's store with it. What it can't
// prove to be that stays: a folder with unsaved work, one an open session names, one another process holds, a link,
// another installation's and another network's, one whose lock file doesn't read, and what isn't a workspace at all.
// Unsaved work of a network nobody here is in any more stays too.
// Once the device left the network the open session's goes as well, and nothing unsaved.
func TestHarnessLeftoverWorkspaces(t *testing.T) {
	starts := newTestHarnessStarts(t)
	starts.first(newHarnessTestWorld(t, nil, nil, starts.args()))
	device := newTestGitHostDevice(t, false)
	device.root = starts.parent
	device.source.write("README.md", "one\n")
	device.source.commit("First")
	device.publish("main:main")
	owner := starts.owners.owner

	saved := starts.leftover(owner)
	repository, _, err := device.clone(saved+"/app", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}
	device.release()
	stores := filepath.Join(device.root, "stores")
	objects := func() int {
		return len(strings.Fields(gitStock(t, filepath.Join(stores, gitHostStoreName("code.example/acme/app")+".git"), "rev-list", "--all", "--objects")))
	}
	if objects() == 0 {
		t.Fatal("the clone left no store")
	}
	starts.world.harness.network = &testHarnessStoreNetwork{client: &EvsClient{args: &EvsClientArgs{GitDirectory: stores, Git: device.settings}, settings: &EvsSettings{}}}

	nowhere := harnessWorkspaceOwner{Instance: owner.Instance, Network: "a network that is gone", Device: "a device that is gone"}
	before := harnessWorkspaceOwner{Instance: owner.Instance, Network: "network before", Device: "device before"}
	unsaved := []string{starts.unsaved(owner), starts.unsaved(nowhere), starts.unsaved(before)}
	saves := []string{starts.leftover(nowhere), starts.leftover(before)}
	// a removal that was cut short, whose repository no longer reads
	cut, lock, err := makeHarnessFolder(starts.parent, before)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cut, "work", ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(lock.goes(), lock.release()); err != nil {
		t.Fatal(err)
	}
	saves = append(saves, filepath.Base(cut))
	empty := starts.leftover(owner)
	locks := starts.leftover(owner)
	if err := os.Remove(filepath.Join(starts.parent, locks)); err != nil {
		t.Fatal(err)
	}

	open := starts.leftover(owner)
	openRun := &harnessOpenRun{AgentId: NewId(), RunId: NewId(), Name: "elsewhere", Workspace: open}
	if err := starts.openRuns.Put(openRun); err != nil {
		t.Fatal(err)
	}
	unread := starts.leftover(owner)
	if err := os.WriteFile(filepath.Join(starts.parent, unread+harnessWorkspaceLockSuffix), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	others := []string{
		starts.leftover(harnessWorkspaceOwner{Instance: "another installation", Network: owner.Network}),
		starts.leftover(harnessWorkspaceOwner{Instance: owner.Instance, Network: "another network"}),
		starts.leftover(harnessWorkspaceOwner{}), unread, harnessWorkspacePrefix + "instructions-1", harnessWorkspacePrefix + "0123",
	}
	for _, name := range others[4:] {
		if err := os.Mkdir(filepath.Join(starts.parent, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(starts.parent, name+harnessWorkspaceLockSuffix), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	linked, elsewhere := starts.leftover(owner), t.TempDir()
	if err := os.Remove(filepath.Join(starts.parent, linked)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(starts.parent, linked)); err != nil {
		t.Skipf("no links here: %v", err)
	}
	others = append(others, linked)

	// the open run's nodes don't read back here, so it isn't reopened and stays registered
	harness, _, _ := starts.next()
	for _, name := range append(saves, saved, empty, locks) {
		if starts.stands(name) || starts.stands(name+harnessWorkspaceLockSuffix) {
			t.Errorf("the leftover %s stayed", name)
		}
	}
	if objects() != 0 {
		t.Error("the store stayed after its last worktree")
	}
	for _, name := range append(slices.Clone(others), open) {
		if !starts.stands(name) || !starts.stands(name+harnessWorkspaceLockSuffix) {
			t.Errorf("%s went", name)
		}
	}
	for _, name := range unsaved {
		starts.holdsItsCommit(name)
	}

	// a record that doesn't read may name any folder, so none goes
	store, err := starts.openRuns.store()
	if err != nil {
		t.Fatal(err)
	}
	broken, err := store.Create(harnessOpenRunPrefix + "broken")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := broken.Commit(); err != nil {
		t.Fatal(err)
	}
	late := starts.leftover(owner)
	if harness.sweepWorkspaces(context.Background()); !starts.stands(late) {
		t.Error("a folder went under a registry that doesn't read")
	}
	// but what a process kept is still the person's to see
	kept, err := harness.KeptFolders(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range unsaved {
		if !slices.ContainsFunc(kept.Folders, func(folder *HarnessKeptFolder) bool { return folder.Id == name }) {
			t.Errorf("%s isn't listed under a registry that doesn't read", name)
		}
	}
	harness.kept.interrupt()

	starts.left = true
	harness.sweepWorkspaces(context.Background())
	for _, name := range unsaved {
		starts.holdsItsCommit(name)
	}
	for _, name := range []string{open, late} {
		if starts.stands(name) || starts.stands(name+harnessWorkspaceLockSuffix) {
			t.Errorf("%s stayed on a device that left the network", name)
		}
	}
	for _, name := range others {
		if !starts.stands(name) {
			t.Errorf("%s went with a network that isn't its own", name)
		}
	}
}

// A run whose every node was erased is over: it leaves the registry at the next start, and its folder with it. One that
// merely doesn't read here stays, folder and all.
func TestHarnessErasedRunLeaves(t *testing.T) {
	node := func(state RecordEntryState) *SessionReadNode { return &SessionReadNode{State: state} }
	erased := &SessionRunView{Nodes: []*SessionReadNode{node(RecordEntryErased), node(RecordEntryExpired)}}
	if _, err := harnessNodesFromSessionView(erased, NewId()); !errors.Is(err, errHarnessRunErased) {
		t.Errorf("an erased run: %v", err)
	}
	for _, view := range []*SessionRunView{{}, {Nodes: []*SessionReadNode{node(RecordEntryErased), node(RecordEntryDeferred)}}} {
		if _, err := harnessNodesFromSessionView(view, NewId()); errors.Is(err, errHarnessRunErased) {
			t.Errorf("a run of %d nodes counts as erased", len(view.Nodes))
		}
	}
	held := &SessionReadNode{Body: &protocol.SessionEntryBody{}}
	for _, c := range []struct {
		other      *SessionReadNode
		isPartGone bool
	}{{other: held, isPartGone: true}, {other: node(RecordEntryDeferred)}, {other: &SessionReadNode{Body: held.Body, Invalid: ErrSessionNodeInvalid}}} {
		view := &SessionRunView{Nodes: []*SessionReadNode{node(RecordEntryErased), c.other}}
		if _, err := harnessNodesFromSessionView(view, NewId()); !errors.Is(err, ErrHarnessReopenUnread) || errors.Is(err, errHarnessRunPartGone) != c.isPartGone {
			t.Errorf("a run whose other node is %+v: %v", c.other, err)
		}
	}

	starts := newTestHarnessStarts(t)
	starts.first(newHarnessTestWorld(t, nil, nil, starts.args()))
	gone := starts.world.agent(t, &HarnessAgentSpec{Name: "erased"}).(*harnessAgent)
	away := starts.world.agent(t, &HarnessAgentSpec{Name: "away"}).(*harnessAgent)
	starts.kill(starts.world.harness)
	starts.world.harness.runReader = &testHarnessErasedReader{erasedRunId: gone.run.Id()}
	if _, reopened, err := starts.next(); len(reopened) != 0 || !errors.Is(err, ErrHarnessReopenUnread) {
		t.Fatalf("reopened %d: %v", len(reopened), err)
	}
	if registered := starts.registered(); len(registered) != 1 || registered[away.run.Id()] != away.workspace.folderName() {
		t.Errorf("registered: %v", registered)
	}
	if starts.stands(gone.workspace.folderName()) || !starts.stands(away.workspace.folderName()) {
		t.Error("the erased run's folder stayed, or the other's went")
	}
}

// Reads one run as erased and no other at all.
type testHarnessErasedReader struct {
	erasedRunId Id
}

func (self *testHarnessErasedReader) Nodes(ctx context.Context, runId Id) ([]*HarnessJournalNode, error) {
	if runId == self.erasedRunId {
		return nil, errHarnessRunErased
	}
	return nil, errors.New("not held here")
}
