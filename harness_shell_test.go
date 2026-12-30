//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A shell whose script is ur's commands with a semicolon between them, and "cat <path>", "save <path> <word>" and "remove
// <path>" in the one repository.
type testHarnessShell struct {
	repoId Id

	stateLock  sync.Mutex
	temporary  []any
	lastScript *HarnessScript
}

func (self *testHarnessShell) RunScript(ctx context.Context, script *HarnessScript) (*HarnessScriptEnd, error) {
	self.stateLock.Lock()
	self.temporary = append(self.temporary, script.Temporary)
	self.lastScript = script
	self.stateLock.Unlock()
	end := &HarnessScriptEnd{Temporary: "scratch"}
	for _, line := range strings.Split(script.Text, ";") {
		words := strings.Fields(line)
		switch words[0] {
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
			answer, err := script.Command(ctx, words, nil)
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
// and its words are no output. ur --help is ur help. The folder that the shell calls /tmp is no other tool's, and those say
// where the file can be read.
func TestShellGitFailsAsGitDoes(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: harnessToolSpecs[HarnessToolGit],
		"read": harnessToolSpecs["read"], "write": harnessToolSpecs["write"]}, &HarnessArgs{Network: network})
	agent := world.agent(t, nil)
	world.router.script(harnessToolsCall(shellCall("git", "git remote -v"), shellCall("help", "--help"),
		[3]string{"read", "read", `{"path":"/tmp/notes.md"}`}, [3]string{"write", "write", `{"path":"/tmp/notes.md","content":"b"}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "look")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	answer := func(id string) string { return testHarnessAskToolText(t, made[len(made)-1], id) }
	ended := struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
	}{}
	if text := answer("git"); json.Unmarshal([]byte(text), &ended) != nil || ended.ExitCode != 1 || ended.Stdout != "" || !strings.Contains(ended.Stderr, "'remote' is not supported") {
		t.Errorf("git remote: %s", text)
	}
	if text := answer("help"); json.Unmarshal([]byte(text), &ended) != nil || ended.ExitCode != 0 || !strings.Contains(ended.Stdout, "git <subcommand>") {
		t.Errorf("--help: %s", text)
	}
	for _, id := range []string{"read", "write"} {
		if text := answer(id); !strings.Contains(text, "ur_bash's own folder /tmp") {
			t.Errorf("%s of /tmp: %s", id, text)
		}
	}
}
