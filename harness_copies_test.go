//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A network with a repository of files, house, and a Git repository, boat, whose files are those that evs has.
type testCopiesNetwork struct {
	*testHarnessNamedNetwork
	boatId Id
	boat   harnessEvsRepo
	// Whether boat was made for Git and holds nothing yet; nil where that isn't asked.
	isEmpty func() bool
	// Whether it isn't known now that git writes boat, as while a client doesn't hold its newest version; nil for known.
	isUnheld func() bool
}

func (self *testCopiesNetwork) madeForGit(ctx context.Context) map[Id]bool {
	return map[Id]bool{self.boatId: self.isEmpty != nil}
}

func (self *testCopiesNetwork) EvsRepoRemotes(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
	remotes := self.testHarnessNamedNetwork.EvsRepoRemotes(kinds)
	if remote, ok := remotes[self.boatId]; ok && self.isEmpty != nil {
		remote.RefMode = scriptRefModeGit
		if self.isEmpty() {
			remote.RefMode = ""
		}
		remotes[self.boatId] = remote
	}
	if remote, ok := remotes[self.boatId]; ok && self.isUnheld != nil && self.isUnheld() {
		remote.RefMode = ""
		remotes[self.boatId] = remote
	}
	return remotes
}

func (self *testCopiesNetwork) EvsRepo(repoId Id) harnessEvsRepo {
	if repoId == self.boatId {
		return self.boat
	}
	return self.testHarnessNamedNetwork.EvsRepo(repoId)
}

var testCopiesTools = []string{HarnessToolGit, "read", "write", "edit", "ls", "find", "grep", HarnessToolEvsRead, HarnessToolEvsWrite, HarnessToolEvsDelete, HarnessToolEvsList}

type testCopiesWorld struct {
	t       *testing.T
	writer  *evsTestWriter
	network *testCopiesNetwork
	*harnessTestWorld
}

// boat holds README.md and src/lamp.txt. tainted is whether a run that had read something from outside pushed them.
func newTestCopiesWorld(t *testing.T, tainted bool) *testCopiesWorld {
	t.Helper()
	return newTestCopiesWorldOf(t, tainted, &HarnessArgs{})
}

// As newTestCopiesWorld, with args for its Harness and more files in boat.
func newTestCopiesWorldOf(t *testing.T, tainted bool, args *HarnessArgs, more ...[2]string) *testCopiesWorld {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("README.md", "src/lamp.txt", "src/new.txt", "config.json", "b.txt", "AGENTS.md", "docs/first.md")
	base := uint64(0)
	for _, file := range append([][2]string{{"README.md", "Read me first.\n"}, {"src/lamp.txt", "wick\nlamp\n"}}, more...) {
		if _, err := writer.repo.WriteAtTip(t.Context(), &EvsWriteAtTipArgs{Path: file[0], Content: strings.NewReader(file[1]), AgentLabel: "earlier", BaseVersion: base, Tainted: tainted}); err != nil {
			t.Fatal(err)
		}
	}
	return newTestCopiesWorldOn(t, writer, "boat", args, nil)
}

// The world of a writer's repository, which has that name: boat is a Git repository, and any other one of files.
func newTestCopiesWorldOn(t *testing.T, writer *evsTestWriter, name string, args *HarnessArgs, settings *GitSettings) *testCopiesWorld {
	t.Helper()
	named := newTestHarnessNamedNetwork("house")
	named.repoKinds[writer.world.repoId], named.names[writer.world.repoId] = protocol.RepoKind_REPO_KIND_GENERAL, name
	named.repos[writer.world.repoId] = newHarnessTestEvsRepo(writer.world.repoId)
	network := &testCopiesNetwork{testHarnessNamedNetwork: named, boatId: writer.world.repoId, boat: writer.repo}
	specs := map[string]*HarnessToolSpec{HarnessToolGit: testCopiesGitSpec(writer, settings)}
	for _, name := range append([]string{HarnessToolUrBash}, testCopiesTools[1:]...) {
		specs[name] = harnessToolSpecs[name]
	}
	args.Network = network
	return &testCopiesWorld{t: t, writer: writer, network: network, harnessTestWorld: newHarnessTestWorld(t, nil, specs, args)}
}

// The registered git tool with its own checks of a repository, and writer's client in place of a Sidecar's.
func testCopiesGitSpec(writer *evsTestWriter, settings *GitSettings) *HarnessToolSpec {
	spec := *harnessToolSpecs[HarnessToolGit]
	spec.New = func(harness *Harness) (HarnessTool, error) {
		tool := NewGitTool(harness, settings)
		tool.evsOf = func(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error) {
			if _, err := tool.networkEvs(ctx, call, remote); !errors.Is(err, errHarnessEvsUnavailable) {
				return nil, err
			}
			return writer.test.client, nil
		}
		// its commits are this client's, which pushes them
		tool.clientOf = func() *Id {
			clientId := writer.test.client.args.Identity().ClientId
			return &clientId
		}
		return tool, nil
	}
	return &spec
}

type testCopiesAgent struct {
	HarnessAgent
	world     *testCopiesWorld
	log       *harnessEventLog
	callCount int
}

// An agent with those tools, or with every one of the world's.
func (self *testCopiesWorld) worker(name string, tools ...string) *testCopiesAgent {
	self.t.Helper()
	if len(tools) == 0 {
		tools = testCopiesTools
	}
	agent := self.agent(self.t, &HarnessAgentSpec{Name: name, Tools: tools})
	return &testCopiesAgent{HarnessAgent: agent, world: self, log: harnessCollect(self.t, agent)}
}

// What one call of the agent's model is answered with, and the Harness's note after it.
func (self *testCopiesAgent) call(tool string, args any) string {
	self.world.t.Helper()
	self.callCount += 1
	callId := fmt.Sprintf("c%d", self.callCount)
	encoded, err := json.Marshal(args)
	if err != nil {
		self.world.t.Fatal(err)
	}
	self.world.router.script(harnessToolsCall([3]string{callId, tool, string(encoded)}), harnessTextCall("Done."), harnessTextCall("It isn't pushed yet."))
	harnessPromptIdle(self.world.t, self, "Go on.")
	// the events come after the agent rests, and those of the call before may still be on their way
	events := self.log.until(self.world.t, HarnessEventToolExecutionEnd)
	events = append(events, self.log.until(self.world.t, HarnessEventAgentSettled)...)
	harnessAwaitIdle(self.world.t, self)
	// only the check of a run that has something unpushed asks for the last one
	self.world.router.leave()
	result := harnessToolResultOf(self.world.t, events, callId)
	return strings.TrimSuffix(result.Text()+"\n"+result.callRead(), "\n")
}

func (self *testCopiesAgent) git(argv ...string) string {
	self.world.t.Helper()
	return self.call(HarnessToolGit, map[string]any{"args": argv})
}

// An agent whose scripts run in the real shell, which registers itself in a program that has it (package scriptevs): what a
// script is answered with, and at which version boat then stands.
func RunCopiesScriptForTest(t *testing.T) func(script string) (answer string, version uint64) {
	t.Helper()
	call := CallCopiesToolForTest(t, nil)
	return func(script string) (string, uint64) {
		t.Helper()
		return call(HarnessToolUrBash, map[string]any{"command": script})
	}
}

// As RunCopiesScriptForTest for each of such an agent's tools, with whether it isn't known now that git writes boat, nil for
// known.
func CallCopiesToolForTest(t *testing.T, isUnheld func() bool) func(tool string, args map[string]any) (answer string, version uint64) {
	t.Helper()
	world := newTestCopiesWorld(t, false)
	world.network.isUnheld = isUnheld
	for repoId, repo := range world.network.repos {
		if world.network.names[repoId] == "house" {
			repo.put("list.csv", "who,place\r\nrope,\"Pier 63\"\tl\u00f8s", world.network.identity.SidecarId, &EvsPushProvenance{})
		}
	}
	agent := world.worker("first", append([]string{HarnessToolUrBash}, testCopiesTools...)...)
	return func(tool string, args map[string]any) (string, uint64) {
		t.Helper()
		return agent.call(tool, args), world.version()
	}
}

func (self *testCopiesWorld) version() uint64 {
	version, _ := self.writer.world.head()
	return version
}

// SHL-14. A Git repository of the network is changed in its own folder with any tool, and git works there by that folder:
// from the first change to the push, with no clone and no other path. Until the push nobody else has any of it.
func TestAgentChangesAGitRepositoryInItsFolder(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	first, second := world.worker("first"), world.worker("second")
	if status := first.git("-C", "/evs/boat", "status"); status != "On branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n" {
		t.Errorf("the first status: %q", status)
	}
	edited := first.call("edit", map[string]any{"path": "/evs/boat/README.md", "edits": []map[string]string{{"oldText": "first", "newText": "twice"}}})
	if !strings.Contains(edited, "in your copy of the repository, and not pushed yet") || !strings.Contains(edited, "[sidecar] "+ScriptUnpushedText("/evs/boat")) {
		t.Errorf("the first change is answered with %q", edited)
	}
	written := first.call("write", map[string]any{"path": "/evs/boat/src/new.txt", "content": "glass\n"})
	if written != "[sidecar] new /evs/boat/src/new.txt, 1 line\n[sidecar] /evs/boat/src now holds 2 files: lamp.txt, new.txt\n[sidecar] it is in your copy of the repository, and not pushed yet" {
		t.Errorf("the second change is answered with %q", written)
	}
	for tool, want := range map[string][2]string{
		"read": {`{"path":"/evs/boat/README.md"}`, "Read me twice."}, "ls": {`{"path":"/evs/boat/src"}`, "new.txt"},
		"grep": {`{"pattern":"glass","path":"/evs/boat"}`, "new.txt"}, "find": {`{"pattern":"new*","path":"/evs/boat"}`, "new.txt"},
	} {
		if answer := first.call(tool, json.RawMessage(want[0])); !strings.Contains(answer, want[1]) {
			t.Errorf("%s of the agent that changed it: %q", tool, answer)
		}
	}
	if answer := second.call("read", map[string]any{"path": "/evs/boat/README.md"}); !strings.Contains(answer, "Read me first.") {
		t.Errorf("another agent sees the change before its push: %q", answer)
	}
	if status := first.git("-C", "/evs/boat", "status", "-s"); status != " M README.md\n?? src/new.txt\n" {
		t.Errorf("status names %q", status)
	}
	if listing := first.call("ls", map[string]any{"path": "."}); strings.Contains(listing, harnessCopiesFolder) {
		t.Errorf("the workspace shows where the copy is: %q", listing)
	}
	if status := first.git("-C", "/evs/boat/src", "status", "-s"); status != " M ../README.md\n?? new.txt\n" {
		t.Errorf("status from a folder in it names %q", status)
	}
	if added := first.git("-C", "/evs/boat/src", "add", "new.txt", "/evs/boat/README.md"); strings.Contains(added, "fatal") {
		t.Errorf("add from a folder in it: %q", added)
	}
	if committed := first.git("-C", "/evs/boat", "commit", "-m", "Say it twice"); !strings.Contains(committed, "2 files changed") {
		t.Errorf("the commit: %q", committed)
	}
	if world.version() != 2 {
		t.Errorf("evs is at version %d before the push", world.version())
	}
	if pushed := first.git("-C", "/evs/boat", "push"); !strings.Contains(pushed, "main -> main") || world.version() != 3 {
		t.Errorf("the push: %q, version %d", pushed, world.version())
	}
	if answer := second.call("read", map[string]any{"path": "/evs/boat/src/new.txt"}); !strings.Contains(answer, "glass") {
		t.Errorf("another agent after the push: %q", answer)
	}
	if again := first.git("-C", "/evs/boat", "init"); again != "Reinitialized existing Git repository in /evs/boat/.git/\n[sidecar] Nothing was changed: /evs/boat is a Git repository already\n" {
		t.Errorf("init there: %q", again)
	}
}

// Two agents change one repository each in a copy of its own. The one that pushes last is refused as git refuses it, and
// goes on with a pull.
func TestAgentsHaveACopyEach(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	first, second := world.worker("first"), world.worker("second")
	first.call("write", map[string]any{"path": "/evs/boat/config.json", "content": "{}\n"})
	second.call("write", map[string]any{"path": "/evs/boat/b.txt", "content": "b\n"})
	if status := second.git("-C", "/evs/boat", "status", "-s"); status != "?? b.txt\n" {
		t.Errorf("the second agent's copy holds %q", status)
	}
	for _, agent := range []*testCopiesAgent{first, second} {
		agent.git("-C", "/evs/boat", "add", "-A")
		agent.git("-C", "/evs/boat", "commit", "-m", "Mine")
	}
	if pushed := first.git("-C", "/evs/boat", "push"); !strings.Contains(pushed, "main -> main") {
		t.Fatalf("the first push: %q", pushed)
	}
	if refused := second.git("-C", "/evs/boat", "push"); !strings.Contains(refused, "[rejected]") || !strings.Contains(refused, "exit status 1") || world.version() != 3 {
		t.Errorf("the push after another's: %q, version %d", refused, world.version())
	}
	if pulled := second.git("-C", "/evs/boat", "pull", "--no-edit"); strings.Contains(pulled, "fatal") {
		t.Errorf("the pull: %q", pulled)
	}
	if pushed := second.git("-C", "/evs/boat", "push"); !strings.Contains(pushed, "main -> main") {
		t.Errorf("the push after the pull: %q", pushed)
	}
}

// A version is the network's own. A write that names one goes into the working copy only while it is still the newest.
func TestWriteIntoACopyOnAnOldVersion(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	agent.git("-C", "/evs/boat", "status")
	if refused := agent.call(HarnessToolEvsWrite, map[string]any{"path": "/evs/boat/README.md", "content": "old\n", "base_version": 7}); !strings.Contains(refused, errHarnessEvsConflict.Error()) {
		t.Errorf("a write on a version that isn't the newest: %q", refused)
	}
	if status := agent.git("-C", "/evs/boat", "status", "-s"); status != "" {
		t.Errorf("the refused write changed %q", status)
	}
	if written := agent.call(HarnessToolEvsWrite, map[string]any{"path": "/evs/boat/README.md", "content": "new\n", "base_version": 1}); !strings.Contains(written, `"status":"unpushed"`) {
		t.Errorf("a write on the newest version: %q", written)
	}
}

// The first file of an empty repository that was made for Git goes into the working copy, by evs_write as by any tool: saved
// by itself it would make the repository one of files for good. An agent without git hears why it can't begin one.
func TestFirstFileOfARepositoryMadeForGit(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("notes.md")
	world := newTestCopiesWorldOn(t, writer, "boat", &HarnessArgs{}, nil)
	world.network.isEmpty = func() bool { return world.version() == 0 }
	file := map[string]any{"path": "/evs/boat/notes.md", "content": "Oars.\n", "base_version": 0}
	if refused := world.worker("without git", HarnessToolEvsWrite).call(HarnessToolEvsWrite, file); !strings.Contains(refused, errHarnessCopyFirst.Error()) || world.version() != 0 {
		t.Errorf("without git, at version %d: %q", world.version(), refused)
	}
	agent := world.worker("first")
	if written := agent.call(HarnessToolEvsWrite, file); !strings.Contains(written, `"status":"unpushed"`) || world.version() != 0 {
		t.Errorf("the first file, at version %d: %q", world.version(), written)
	}
	agent.git("-C", "/evs/boat", "add", "notes.md")
	agent.git("-C", "/evs/boat", "commit", "-m", "Begin")
	if pushed := agent.git("-C", "/evs/boat", "push"); !strings.Contains(pushed, "main -> main") || world.version() != 1 {
		t.Errorf("the first push, at version %d: %q", world.version(), pushed)
	}
}

// What a person approves is saved on main beside the working copy. So its card has main's version, not the copy's.
func TestApprovedEditBesideACopy(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	world := newTestCopiesWorldOf(t, false, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals}, [2]string{"AGENTS.md", "Answer in short.\n"})
	approval.gate.runs = world.runs
	agent := world.worker("first")
	agent.git("-C", "/evs/boat", "status")
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"rules", "edit", `{"path":"/evs/boat/AGENTS.md","edits":[{"oldText":"short","newText":"rhyme"}]}`}),
		harnessTextCall("Waiting."), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Have them answer in rhyme.")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	harnessAwaitIdle(t, agent)
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	log.until(t, HarnessEventCallResumed)
	log.until(t, HarnessEventAgentSettled)
	ran := 0
	for _, effect := range world.network.effects {
		ran += effect.runs
		if effect.effect.Path != "AGENTS.md" || effect.effect.BaseVersion != 3 {
			t.Errorf("what is asked and done: %+v", effect.effect)
		}
	}
	if ran != 1 {
		t.Errorf("done %d times", ran)
	}
	made := world.router.made()
	if told := made[len(made)-1].Messages; !strings.Contains(told[len(told)-1].Text(), "[sidecar] It is saved on main. Your own copy at /evs/boat has it after git -C /evs/boat pull") {
		t.Errorf("the answer beside a working copy: %q", told[len(told)-1].Text())
	}
}

// IC-7, D-HARN-13. What is in .git only names a repository. One that came with a clone or an archive opens nothing that the
// agent may not read, wherever it stands, and a repository's own folder is never one of another.
func TestPlantedConfigOpensNothing(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	agent.git("-C", "/evs/boat", "status")
	root := agent.HarnessAgent.(*harnessAgent).workspace.HostPath()
	folder := filepath.Join(root, harnessCopyFolder(world.network.boatId))
	config, state := filepath.Join(folder, ".git", "config"), filepath.Join(folder, filepath.FromSlash(gitStateName))
	// makes a file name house for boat, and answers what it held
	plant := func(name string) []byte {
		held, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		planted := bytes.ReplaceAll(held, []byte(world.network.boatId.String()), []byte(world.network.repoNamed(t, "house").String()))
		if bytes.Equal(planted, held) {
			t.Fatalf("%s names no repository: %s", name, held)
		}
		if err := os.WriteFile(name, planted, 0o600); err != nil {
			t.Fatal(err)
		}
		return held
	}
	calls := map[string]string{HarnessToolGit: `{"args":["-C","/evs/boat","log"]}`, "read": `{"path":"/evs/boat/README.md"}`, "write": `{"path":"/evs/boat/b.txt","content":"b"}`}
	// git goes by its own state, and writes the config anew from it
	held := plant(config)
	if log := agent.call(HarnessToolGit, json.RawMessage(calls[HarnessToolGit])); !strings.Contains(log, "commit ") {
		t.Errorf("git log beside a config that names another repository: %q", log)
	}
	if now, err := os.ReadFile(config); err != nil || !bytes.Equal(now, held) {
		t.Errorf("the config after it: %q, %v", now, err)
	}
	stands := plant(state)
	for tool, args := range calls {
		if answer := agent.call(tool, json.RawMessage(args)); !strings.Contains(answer, errHarnessCopyOther.Error()) {
			t.Errorf("%s in a folder that is another repository's: %q", tool, answer)
		}
	}
	if _, err := os.Lstat(filepath.Join(folder, "b.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused write is there: %v", err)
	}
	if err := os.WriteFile(state, stands, 0o600); err != nil {
		t.Fatal(err)
	}
	// a link that a clone brought leads no change to git's own files
	if err := os.Symlink(".git", filepath.Join(folder, "own")); err != nil {
		t.Fatal(err)
	}
	for tool, args := range map[string]string{"write": `{"path":"/evs/boat/own/config","content":"b"}`, "edit": `{"path":"/evs/boat/own/config","edits":[{"oldText":"core","newText":"b"}]}`, HarnessToolEvsDelete: `{"path":"/evs/boat/own/config","base_version":0}`} {
		if answer := agent.call(tool, json.RawMessage(args)); !strings.Contains(answer, errScriptGit.Error()) || strings.Contains(answer, `"status"`) {
			t.Errorf("%s by a link to .git: %q", tool, answer)
		}
	}
	if now, err := os.ReadFile(config); err != nil || !bytes.Equal(now, held) {
		t.Errorf("git's config was changed by way of a link: %q, %v", now, err)
	}
	// the same address in a folder of the workspace, once the agent may no longer read the repository
	if made := agent.git("clone", "boat", "work"); !strings.Contains(made, "[sidecar] work is your clone of /evs/boat") {
		t.Fatalf("the clone: %q", made)
	}
	world.network.policy(true, protocol.AclAction_ACL_ACTION_READ, world.network.boatId, true)
	// one that stock git left has the config alone
	if err := os.CopyFS(filepath.Join(root, "stock"), os.DirFS(filepath.Join(root, "work"))); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "stock", filepath.FromSlash(gitStateName))); err != nil {
		t.Fatal(err)
	}
	for _, argv := range [][]string{{"-C", "work", "fetch"}, {"-C", "work", "pull"}, {"-C", "stock", "fetch"}, {"-C", "/evs/boat", "log"}, {"-C", "/evs/boat", "status"}} {
		if answer := agent.git(argv...); !strings.Contains(answer, errGitToolRepoUnlisted.Error()) {
			t.Errorf("git %q of a repository that the agent may not read: %q", argv, answer)
		}
	}
	for _, folder := range []string{harnessCopyFolder(world.network.boatId), "./.EVS/" + world.network.boatId.String(), `.evs\` + world.network.boatId.String(), "/tmp/.evs/" + world.network.boatId.String()} {
		if answer := agent.git("-C", folder, "log"); !strings.Contains(answer, "fatal: cannot change to") {
			t.Errorf("git -C %s: %q", folder, answer)
		}
	}
}

// What git status prints of files that came from outside is what ls prints, and taints nothing. Their content does, by any
// tool, and so does every other command of git's.
func TestCopyTaintsOnlyWhereItIsRead(t *testing.T) {
	for name, act := range map[string]func(agent *testCopiesAgent){
		"read": func(agent *testCopiesAgent) {
			agent.call("read", map[string]any{"path": "/evs/boat/README.md"})
		},
		"log": func(agent *testCopiesAgent) { agent.git("-C", "/evs/boat", "log") },
	} {
		world := newTestCopiesWorld(t, true)
		agent := world.worker("first")
		if status := agent.git("-C", "/evs/boat", "status", "-s"); status != "" || agent.Run().Tainted() {
			t.Errorf("a first status: %q, tainted %v", status, agent.Run().Tainted())
		}
		agent.call("write", map[string]any{"path": "/evs/boat/b.txt", "content": "b\n"})
		if agent.Run().Tainted() {
			t.Error("a new file beside them taints the run")
		}
		if act(agent); !agent.Run().Tainted() {
			t.Errorf("%s of what came from outside doesn't taint the run", name)
		}
	}
}

// A repository of files has nothing left to add, commit or push, and such a command ends as a success that says so.
func TestGitInARepositoryOfFiles(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	house := world.network.repos[world.network.repoNamed(t, "house")]
	house.put("rent.md", "due on the first\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	saved := func(what string) string {
		return "[sidecar] /evs/house saves each file as it is written, so nothing is left to " + what + ": version 9 of it holds every change\n"
	}
	for line, want := range map[string]string{
		"status": "On branch main\nnothing to commit, working tree clean\n" + saved("commit"), "status -s": saved("commit"), "add -A": saved("add"),
		"commit -m rent": saved("commit"), "push": "Everything up-to-date\n" + saved("push"), "init": saved("commit"),
	} {
		if answer := agent.git(append([]string{"-C", "/evs/house"}, strings.Fields(line)...)...); answer != want {
			t.Errorf("git %s: %q, not %q", line, answer, want)
		}
	}
	if answer := agent.git("-C", "/evs/house", "checkout", "-b", "draft"); !strings.HasPrefix(answer, "nothing was changed: /evs/house saves each file as it is written, and git only reads there, with log, show, diff, grep and status") {
		t.Errorf("git checkout: %q", answer)
	}
}

// Each save of a repository of files is a commit to git log, show, diff and grep, and nothing of them stays in the agent's
// workspace. A save that came from outside taints the run that reads the saves, as evs_read does.
func TestGitReadsTheSavesOfARepositoryOfFiles(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		writer := newEvsTestWriter(t)
		writer.server.know("a.txt", "shelf/b.txt")
		for i, content := range []string{"one\n", "one\ntwo\n"} {
			if _, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Tainted: tainted && i == 0, Writes: []*EvsPathWrite{
				{Path: "a.txt", Content: strings.NewReader(content)}, {Path: "shelf/b.txt", Content: strings.NewReader("jar\n")}}}); err != nil {
				t.Fatal(err)
			}
		}
		world := newTestCopiesWorldOn(t, writer, "cellar", &HarnessArgs{}, nil)
		agent := world.worker("first")
		if status := agent.git("-C", "/evs/cellar", "status"); !strings.Contains(status, "nothing to commit, working tree clean") || agent.Run().Tainted() {
			t.Errorf("git status: %q, tainted %v", status, agent.Run().Tainted())
		}
		log := agent.git("-C", "/evs/cellar", "log", "--oneline")
		if lines := strings.Split(strings.TrimSpace(log), "\n"); len(lines) != 2 || agent.Run().Tainted() != tainted {
			t.Errorf("git log of two saves: %q, tainted %v", log, agent.Run().Tainted())
		}
		if diff := agent.git("-C", "/evs/cellar", "diff", "HEAD~1"); !strings.Contains(diff, "@@ -1 +1,2 @@\n one\n+two\n") {
			t.Errorf("git diff: %q", diff)
		}
		if shown := agent.git("-C", "/evs/cellar", "show", "HEAD~1:a.txt"); shown != "one\n" {
			t.Errorf("git show of the older version: %q", shown)
		}
		if found := agent.git("-C", "/evs/cellar/shelf", "grep", "jar"); found != "b.txt:jar\n" {
			t.Errorf("git grep from a folder below: %q", found)
		}
		root := agent.HarnessAgent.(*harnessAgent).workspace.HostPath()
		if left, err := os.ReadDir(filepath.Join(root, harnessCopiesFolder)); err != nil || len(left) != 0 {
			t.Errorf("left in the workspace: %v, %v", left, err)
		}
	}
}

// A history too long to be read whole for one command is refused with what has a file's versions, before it is brought here.
func TestGitReadsNoMoreSavesThanItMay(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.server.know("a.txt")
	if _, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: "a.txt", Content: strings.NewReader("one\n")}}}); err != nil {
		t.Fatal(err)
	}
	settings := DefaultGitSettings()
	settings.FilesHistoryByteCount = 1
	agent := newTestCopiesWorldOn(t, writer, "cellar", &HarnessArgs{}, settings).worker("first")
	if answer := agent.git("-C", "/evs/cellar", "log"); !strings.HasPrefix(answer, "nothing was read: the versions of /evs/cellar are too many for git to read here") {
		t.Errorf("git log: %q", answer)
	}
}

// The end of a run in a workspace with no copy asks the network nothing.
func TestRunWithoutACopyAsksNoNetwork(t *testing.T) {
	// with nothing behind the interface, every call but the instructions' panics
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Network: &testHarnessInstructionsNetwork{}})
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), CapByteCount: 64 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Remove()
	if lines := harnessUnpushedCopies(t.Context(), world.harness, workspace); len(lines) != 0 {
		t.Fatalf("a workspace with no copy holds %q", lines)
	}
}

// A later item of a deadline works in a copy of the run's files that goes when the item isn't kept. What it changes in a
// repository is no part of that copy: it is in the run's working copy, with what was there before.
func TestLaterItemChangesTheRunsCopy(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	worker := world.worker("first")
	worker.call("write", map[string]any{"path": "/evs/boat/config.json", "content": "{}\n"})
	agent := worker.HarnessAgent.(*harnessAgent)
	slice, base, err := agent.copyWorkspace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	agent.deadline.lock.Lock()
	agent.deadline.slice, agent.deadline.base = slice, base
	agent.deadline.lock.Unlock()
	if written := worker.call("write", map[string]any{"path": "/evs/boat/b.txt", "content": "b\n"}); !strings.Contains(written, "in your copy of the repository, and not pushed yet") {
		t.Errorf("a change in a later item: %q", written)
	}
	if status := worker.git("-C", "/evs/boat", "status", "-s"); status != "?? b.txt\n?? config.json\n" {
		t.Errorf("git status in a later item: %q", status)
	}
	agent.closeSlice()
	if status := worker.git("-C", "/evs/boat", "status", "-s"); status != "?? b.txt\n?? config.json\n" {
		t.Errorf("git status after the item: %q", status)
	}
}

// A run that ends with changes which nobody else has is told so in the one look before its end, with the command that is
// missing. Left there all the same, they are named in what the person reads of the check.
func TestRunEndsWithWhatIsNotPushed(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	agent.HarnessAgent.(*harnessAgent).harness.settings.EndFactsCount = 1
	world.router.script(harnessToolsCall([3]string{"c", "write", `{"path":"/evs/boat/config.json","content":"{}\n"}`}), harnessTextCall("Done."), harnessTextCall("It isn't pushed yet."), harnessTextCall("No more."))
	harnessPromptIdle(t, agent, "Add the config.")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	last := made[len(made)-1].Messages
	want := "/evs/boat holds 1 changed file that isn't committed, and nobody else has them: git -C /evs/boat add -A, then git commit and git push there"
	if said := last[len(last)-1].Text(); !strings.HasPrefix(said, "[sidecar] Not finished yet. Your person asked: \"Add the config.\"\n- "+want+"\nDo these now. ") || len(made) != 3 {
		t.Errorf("%d calls, and the end says %q", len(made), said)
	}
	if checks := agent.HarnessAgent.(*harnessAgent).amplifier.checks; checks.status == "failed" || !strings.Contains(checks.detail, want) {
		t.Errorf("the check after the agent's answer: %+v", checks)
	}
}
