//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A shell whose script is ur's commands with a semicolon between them, "cd <folder>", and "cat <path>", "save <path> <word>"
// and "remove <path>" in the one repository, and "curl <path>", which sends a form.
type testHarnessShell struct {
	repoId Id

	stateLock  sync.Mutex
	temporary  []any
	lastScript *HarnessScript
	folders    []HarnessScriptFolders
}

func (self *testHarnessShell) RunScript(ctx context.Context, script *HarnessScript) (*HarnessScriptEnd, error) {
	self.stateLock.Lock()
	self.temporary, self.folders = append(self.temporary, script.Temporary), append(self.folders, script.Folders)
	self.lastScript = script
	self.stateLock.Unlock()
	end, folder := &HarnessScriptEnd{Temporary: "scratch"}, harnessShellFolder
	for _, line := range strings.Split(script.Text, ";") {
		words := strings.Fields(line)
		switch words[0] {
		case "cd":
			folder = words[1]
		case "mkdir":
			end.Folders = testMadeFolders{self.repoId.String(): {words[1]}}
		case "curl":
			// of a script that ends where its request waits, as scriptevs does it
			if script.Web == nil {
				end.Stderr += "no curl\n"
				continue
			}
			answer, err := script.Web(ctx, testWebAskWith("POST", words[1], "a=1"))
			if HarnessScriptEnds(err) {
				return end, err
			} else if err != nil {
				end.Stderr, end.Status = end.Stderr+err.Error()+"\n", 9
				continue
			}
			content, err := io.ReadAll(answer.Stream)
			if err != nil {
				return end, err
			}
			end.Stdout += string(content)
		case "crash":
			end.Crash, end.Status, end.Stderr = words[1], 70, "a fault in the shell\n"
			return end, nil
		case "cat":
			reply := &ScriptReadReply{}
			if err := script.Files(ctx, DaemonMethodScriptRead, &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: self.repoId, Path: words[1]}}, reply); err != nil {
				return end, err
			}
			if reply.Refusal != nil {
				end.Stderr += reply.Refusal.Kind + "\n"
				continue
			}
			end.Stdout += string(reply.Content)
		case "save", "remove":
			change := &ScriptChange{Path: words[1], Remove: words[0] == "remove"}
			if !change.Remove {
				change.Content = []byte(words[2])
			}
			reply := &ScriptSaveReply{}
			if err := script.Files(ctx, DaemonMethodScriptSave, &ScriptSaveParams{RepoId: self.repoId, Changes: []*ScriptChange{change}}, reply); err != nil {
				return end, err
			}
			if reply.Refusal != nil {
				end.Stderr += reply.Refusal.Kind + ": " + reply.Refusal.Text + "\n"
			}
		default:
			answer, err := script.Command(WithHarnessScriptFolder(ctx, folder), words, nil)
			if err != nil {
				return end, err
			}
			end.Stdout, end.Stderr, end.Status = end.Stdout+answer.Stdout, end.Stderr+answer.Stderr, answer.Status
		}
	}
	return end, nil
}

func newTestHarnessShell() (*testHarnessShell, *harnessTestNetwork, *harnessTestEvsRepo) {
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	return &testHarnessShell{repoId: repoId}, network, repo
}

func (self *testHarnessShell) spec() *HarnessToolSpec {
	return &HarnessToolSpec{Name: HarnessToolUrBash, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: func(harness *Harness) (HarnessTool, error) {
		return &harnessShellTool{harness: harness, shell: self}, nil
	}}
}

func shellCall(id string, script string) [3]string {
	args, _ := json.Marshal(map[string]string{"command": script})
	return [3]string{id, HarnessToolUrBash, string(args)}
}

// A script ends at the first command that its person has to allow, which parks by itself: once they allow it, it alone
// runs, and what the script did before isn't done again (SHL-6).
func TestShellCommandWaitsForThePersonAlone(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	shell, network, _ := newTestHarnessShell()
	stateLock, looks := sync.Mutex{}, 0
	held := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: HarnessToolComputeBalance, tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
		execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "sent", Trust: HarnessToolTrusted}, nil
		}}}, true, HarnessProfileLocal)
	look := harnessTestSpec(&harnessTestTool{name: ListenersToolName, execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		stateLock.Lock()
		defer stateLock.Unlock()
		looks += 1
		return &HarnessToolResult{Text: "one listener", Trust: HarnessToolTrusted}, nil
	}}, true, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), held.Name: held, look.Name: look},
		&HarnessArgs{Gate: approval.gate, Approvals: approval.approvals, Network: network})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall(shellCall("s", "listeners; compute status; compute status; listeners")), harnessTextCall("waiting"), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "look, then send")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	if view.ToolName != HarnessToolComputeBalance || view.CallId != "s" {
		t.Errorf("what waits is %s of the call %s", view.ToolName, view.CallId)
	}
	harnessAwaitIdle(t, agent)
	encoded, err := json.Marshal(world.router.made()[1])
	if err != nil {
		t.Fatal(err)
	}
	if said := string(encoded); !strings.Contains(said, "one listener") || !strings.Contains(said, "what comes after it didn't run") || !strings.Contains(said, "waiting_on") {
		t.Errorf("the model reads %s", said)
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	log.until(t, HarnessEventCallResumed)
	harnessAwaitIdle(t, agent)
	stateLock.Lock()
	defer stateLock.Unlock()
	if looks != 1 || approval.effect.count() != 1 {
		t.Errorf("the script's first command ran %d times, and the one that waited %d", looks, approval.effect.count())
	}
}

// A script that ended by a fault in the shell itself is an answer like any other, and the log has the place of the fault.
func TestShellCrashIsLogged(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	log := &testLineLogger{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network, Log: log})
	agent := world.agent(t, nil)
	world.router.script(harnessToolsCall(shellCall("s", "crash place.go:7")), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "look")
	harnessAwaitIdle(t, agent)
	if encoded, err := json.Marshal(world.router.made()[1]); err != nil || !strings.Contains(string(encoded), "a fault in the shell") {
		t.Errorf("the model reads %s, %v", encoded, err)
	}
	if said := log.text(); !strings.Contains(said, "a script ended by a fault in ur bash itself: place.go:7") {
		t.Errorf("the log has %q", said)
	}
}

// A script reads and writes what the agent's file tools may. What an untrusted file holds taints the run before the script
// has it, and fences the result. Commands outside of the agent's ceiling and the person's own aren't there.
func TestShellIsHeldAsTheToolsAre(t *testing.T) {
	shell, network, repo := newTestHarnessShell()
	repo.put("mine.md", "Plum's lamps\n", network.identity.SidecarId, &EvsPushProvenance{})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network})
	agent := world.agent(t, &HarnessAgentSpec{Tools: []string{HarnessToolUrBash}}).(*harnessAgent)
	text := func(id string, script string) string {
		t.Helper()
		world.router.script(harnessToolsCall(shellCall(id, script)), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "go on")
		harnessAwaitIdle(t, agent)
		made := world.router.made()
		encoded, err := json.Marshal(made[len(made)-1])
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	if said := text("a", "listeners; models set; save .claude/skills/x/SKILL.md hello; save notes.txt hello"); !strings.Contains(said, "No such command in this run") ||
		!strings.Contains(said, "Only the person") || !strings.Contains(said, "instructions for agents") || len(repo.written()) != 1 {
		t.Errorf("%d writes, and the model reads %s", len(repo.written()), said)
	}
	if write := repo.written()[0]; write.Writes[0].Path != "notes.txt" || write.AgentId == nil {
		t.Errorf("a script wrote %+v", write)
	}
	text("b", "cat mine.md")
	shell.stateLock.Lock()
	defer shell.stateLock.Unlock()
	if len(shell.temporary) != 2 || shell.temporary[0] != nil || shell.temporary[1] != "scratch" {
		t.Errorf("/tmp of the agent's scripts: %v", shell.temporary)
	}
}

// SKL-19. What a script prints is in its answer as it is. <, > and & came as \u003c, \u003e and \u0026, and a model that wrote
// back what it had read wrote those.
func TestShellAnswersWithWhatWasPrinted(t *testing.T) {
	shell, network, repo := newTestHarnessShell()
	repo.put("sign.html", "<b>Potter & Daughter</b>", network.identity.SidecarId, &EvsPushProvenance{})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil)
	world.router.script(harnessToolsCall(shellCall("s", "cat sign.html")), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "read the sign")
	harnessAwaitIdle(t, agent)
	if answer := testHarnessAskToolText(t, world.router.made()[1], "s"); answer != "<b>Potter & Daughter</b>" {
		t.Errorf("the script's answer is %s", answer)
	}
}

// The guard taints the run, write-ahead, and marks a read of the vault private.
func TestShellGuardTaintsTheRun(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil).(*harnessAgent)
	run := agent.run
	call := agent.newLoopCall(run, &HarnessPiToolCall{Id: "c", Name: HarnessToolUrBash})
	guard := &harnessShellGuard{network: network, call: call}
	if tainted, _ := guard.runsProvenance(t.Context()); tainted || guard.contentTainted() {
		t.Error("a new run is tainted")
	}
	if err := guard.taintContent(harnessCallContext(t.Context(), call)); err != nil {
		t.Fatal(err)
	}
	if tainted, _ := guard.runsProvenance(t.Context()); !tainted || !guard.contentTainted() || !run.Tainted() {
		t.Error("the run isn't tainted")
	}
}

// Git in a script ends as git does, so that what the script does next goes by it: a form that isn't there is no success,
// and its words are no output. ur --help is ur help.
func TestShellGitFailsAsGitDoes(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: harnessToolSpecs[HarnessToolGit]}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil)
	world.router.script(harnessToolsCall(shellCall("git", "git remote -v"), shellCall("help", "--help")), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "look")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	answer := func(id string) string { return testHarnessAskToolText(t, made[len(made)-1], id) }
	if text := answer("git"); !strings.HasPrefix(text, "[sidecar] exit 1\n") || !strings.Contains(text, "'remote' is not supported") {
		t.Errorf("git remote: %s", text)
	}
	if text := answer("help"); strings.HasPrefix(text, "[sidecar]") || !strings.Contains(text, "git <subcommand>") {
		t.Errorf("--help: %s", text)
	}
}

// What git says of a clone in a script stands beside the script's output as ours, wherever its standard error went, and a
// line of its output that looks the same is quoted.
func TestShellTellsWhatACloneMade(t *testing.T) {
	writer, network := newGitTestFolderNetwork(t)
	shell := &testHarnessShell{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: testGitFolderSpec(writer)}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil)
	world.router.script(harnessToolsCall(shellCall("c", "git clone lantern; git clone lantern; git clone lantern")), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "look")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	text := testHarnessAskToolText(t, made[len(made)-1], "c")
	if want := "[sidecar] lantern is your clone of /evs/lantern, branch main, which has no commit yet\n" +
		"[sidecar] lantern is already your clone of /evs/lantern, and nothing in it was changed. Nothing was cloned: work there"; !strings.Contains(text, "exists and is not an empty directory.\n"+want) || strings.Count(text, "is already your clone") != 1 {
		t.Errorf("the clones are answered with\n%s\nand not with\n%s", text, want)
	}
}

// A script's commands say no more than a few notes, and how many were left out.
func TestShellNotesOfCommandsAreBounded(t *testing.T) {
	seen := &harnessShellSeen{settings: &HarnessShellNoteSettings{SaidCount: 2}, check: func(text string) string { return strings.ReplaceAll(text, "hidden", "***") }}
	for _, text := range []string{"", "[sidecar] a hidden one\n", "[sidecar] a hidden one\n", "one\n[sidecar] two\n", "three\n", "four\n"} {
		seen.noteSaid(text)
	}
	if text := (&harnessShellResult{Said: seen.saidText()}).text(); text != "[sidecar] a *** one\n[sidecar] one\n[sidecar] two\n[sidecar] 2 more notes on the script's commands were left out" {
		t.Errorf("%s", text)
	}
}

// SKL-19. What scripts call /tmp is the agent's workspace for each of its tools: a path that a script printed names the same
// file to read, write, edit and ls, and a clone that git made there is the folder that a script goes to. The answers say
// how the path was read, and the record keeps the model's own words.
func TestShellFolderIsTheWorkspaceOfEachTool(t *testing.T) {
	writer, network := newGitTestFolderNetwork(t)
	shell := &testHarnessShell{}
	specs := map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: testGitFolderSpec(writer)}
	for _, name := range []string{"read", "write", "edit", "ls", "grep"} {
		specs[name] = harnessToolSpecs[name]
	}
	world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{Network: network})
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	workspace := agent.(*harnessAgent).workspace
	clone, closeClone, err := newGitWorkspaceFileSystem(workspace, "lamp")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClone()
	if _, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: clone, Settings: DefaultGitSettings(), Remote: EvsRepoIdUrl(network.identity, network.repoNamed(t, "lantern"))}); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessToolsCall([3]string{"write", "write", `{"path":"/tmp/lamp/a.txt","content":"wick\nlamp\n"}`}),
		harnessToolsCall([3]string{"edit", "edit", `{"path":"/tmp/lamp/a.txt","edits":[{"oldText":"wick","newText":"shade"}]}`}),
		harnessToolsCall([3]string{"read", "read", `{"path":"/tmp/lamp/a.txt"}`}, [3]string{"ls", "ls", `{"path":"/tmp/lamp"}`}, [3]string{"root", "ls", `{"path":"/tmp"}`},
			[3]string{"grep", "grep", `{"path":"/tmp/lamp","pattern":"shade"}`}),
		harnessToolsCall(shellCall("commit", "cd /tmp/lamp; git add -A; git commit -m first"), [3]string{"log", HarnessToolGit, `{"args":["-C","/tmp/lamp","log","--oneline"]}`},
			[3]string{"inner", HarnessToolGit, `{"args":["-C","/tmp/lamp/src","status"]}`}, [3]string{"git", "read", `{"path":"/tmp/lamp/.git/config"}`},
			[3]string{"out", "read", `{"path":"/tmp/../etc/hosts"}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "go on")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	for id, want := range map[string]string{
		"write": "Successfully wrote", "edit": "Successfully", "read": "shade\nlamp", "ls": "a.txt", "root": "lamp/", "grep": "shade",
		"commit": "(root-commit)", "log": " first", "inner": "fatal: cannot change to 'lamp/src': No such file or directory", "git": "only git writes", "out": "a .. component",
	} {
		if text := testHarnessAskToolText(t, made[len(made)-1], id); !strings.Contains(text, want) {
			t.Errorf("%s answered %q, not %q", id, text, want)
		}
	}
	if data, _, err := workspace.ReadFile("lamp/a.txt", 100); err != nil || string(data) != "shade\nlamp\n" {
		t.Errorf("the workspace holds %q, %v", data, err)
	}
	if read := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "read").callRead(); !strings.Contains(read, harnessShellFolderNote) {
		t.Errorf("nothing says how the path was read: %q", read)
	}
	if held := shell.lastScript.Workspace; held == nil || held.Directory != workspace.HostPath() {
		t.Errorf("the script has the workspace %+v", held)
	}
}

// What a script writes counts against the workspace's limit, and is refused past it until something is deleted.
func TestShellWritesAreWithinTheWorkspacesLimit(t *testing.T) {
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), CapByteCount: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Remove()
	if _, err := workspace.WriteFile("a.txt", make([]byte, 60)); err != nil {
		t.Fatal(err)
	}
	script := harnessScriptWorkspace(t.Context(), workspace)
	if err := script.Reserve(30); err != nil {
		t.Error(err)
	}
	if err := script.Reserve(41); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Errorf("past the limit: %v", err)
	}
	// nothing of the 30 was written, so a count finds the room again
	if err := script.Reserve(40); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(filepath.Join(script.Directory, "b.txt"), make([]byte, 40), 0o600); err != nil {
		t.Fatal(err)
	}
	script.Changing("b.txt")
	script.changed()
	if used, err := workspace.Usage(); err != nil || used != 100 {
		t.Errorf("the workspace holds %d, %v", used, err)
	}
	if _, err := workspace.WriteFile("c.txt", []byte("c")); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Errorf("a tool's write past what a script wrote: %v", err)
	}
}

// A script that went to a repository of the person's and commits there changes no other project: the workspace's one clone
// is of another repository, and git would have taken it for the folder. From its own repository's folder the clone is meant.
func TestShellGitCommitsInNoOtherProject(t *testing.T) {
	writer, network := newGitTestFolderNetwork(t)
	shell := &testHarnessShell{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: testGitFolderSpec(writer)}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil)
	workspace := agent.(*harnessAgent).workspace
	clone, closeClone, err := newGitWorkspaceFileSystem(workspace, "lamp")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClone()
	remote := EvsRepoIdUrl(network.identity, network.repoNamed(t, "lantern"))
	if _, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: clone, Settings: DefaultGitSettings(), Remote: remote}); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("lamp/a.txt", []byte("one\n")); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessToolsCall(shellCall("other", "cd /evs/house; git add -A; git commit -m Initial"),
		shellCall("own", "cd /evs/lantern; git add -A; git commit -m first")), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "commit it")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	if text := testHarnessAskToolText(t, made[len(made)-1], "other"); strings.Contains(text, "[sidecar] exit") || !strings.Contains(text, "/evs/house saves each file as it is written, so nothing is left to commit") || strings.Contains(text, "(root-commit)") {
		t.Errorf("git from the folder of files: %s", text)
	}
	// the run's own copy of the clone's repository has none of the clone's files
	if text := testHarnessAskToolText(t, made[len(made)-1], "own"); !strings.Contains(text, "[sidecar] exit 1\n") || !strings.Contains(text, "nothing to commit") || strings.Contains(text, "a.txt") {
		t.Errorf("git from the folder of the clone's repository: %s", text)
	}
}
