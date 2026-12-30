//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// An agent with the tools of files, and scripts over the repository of files workshop.
type testReportWorld struct {
	*harnessTestWorld
	t        *testing.T
	agent    *harnessAgent
	workshop *harnessTestEvsRepo
	network  *testHarnessNamedNetwork
	// The device whose repository lantern git reaches.
	writer *evsTestWriter
	// Whether git reaches no network.
	away atomic.Bool
}

func newTestReportWorld(t *testing.T) *testReportWorld {
	t.Helper()
	writer, network := newGitTestFolderNetwork(t)
	workshopId := network.repoNamed(t, "house")
	network.names[workshopId] = "workshop"
	shell, git, world := &testHarnessShell{repoId: workshopId}, testGitFolderSpec(writer), &testReportWorld{t: t, workshop: network.repos[workshopId], network: network, writer: writer}
	reaches := git.New
	git.New = func(harness *Harness) (HarnessTool, error) {
		tool, err := reaches(harness)
		if tool, ok := tool.(*GitTool); ok {
			evsOf := tool.evsOf
			tool.evsOf = func(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error) {
				if world.away.Load() {
					return nil, errHarnessEvsUnavailable
				}
				return evsOf(ctx, call, remote)
			}
			// its commits are this client's, which pushes them
			tool.clientOf = func() *Id {
				clientId := writer.test.client.args.Identity().ClientId
				return &clientId
			}
		}
		return tool, err
	}
	specs := map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: git}
	for _, name := range []string{"read", "write", "edit", HarnessToolEvsRead, HarnessToolEvsWrite, HarnessToolEvsDelete, HarnessToolEvsList} {
		specs[name] = harnessToolSpecs[name]
	}
	world.harnessTestWorld = newHarnessTestWorld(t, nil, specs, &HarnessArgs{Network: network})
	world.workshop.put("contact.md", "Kiln Street 4\n", network.identity.SidecarId, &EvsPushProvenance{})
	world.agent = world.harnessTestWorld.agent(t, nil).(*harnessAgent)
	return world
}

// Has the agent make calls and report what it did, and answers how many requests that took.
func (self *testReportWorld) run(report string, calls ...[3]string) int {
	self.t.Helper()
	before := len(self.router.made())
	self.router.script(harnessToolsCall(calls...), harnessTextCall(report))
	harnessPromptIdle(self.t, self.agent, "keep the address")
	harnessAwaitIdle(self.t, self.agent)
	return len(self.router.made()) - before
}

// What the check says of a report, "" for nothing.
func (self *testReportWorld) finds(report string) string {
	self.t.Helper()
	return strings.Join(self.agent.reportFinding(self.t.Context(), self.agent.checkingWorkspace(), report, "").claims, "; ")
}

// SKL-19. What the Harness itself found missing is told in its own words. They came fenced as a stranger's text, which a
// model is told not to act on, and it repaired nothing.
func TestReportOfAMissingWriteIsToldAsTheHarnesss(t *testing.T) {
	world := newTestReportWorld(t)
	world.router.script(harnessTextCall("I wrote old.md, and I ran `make them`."), harnessTextCall("I wrote nothing."))
	harnessPromptIdle(t, world.agent, "keep the address")
	harnessAwaitIdle(t, world.agent)
	made := world.router.made()
	told := testHarnessLastUserText(made[len(made)-1])
	want := "Check failed. Repair the result before delivering it.\nno recorded write to old.md\n" + HarnessUntrustedText("check evidence", "no recorded execution of make them")
	if len(made) != 2 || !strings.HasPrefix(told, want) {
		t.Errorf("after %d requests the model was told %q", len(made), told)
	}
}

// SKL-19. A report of a write that stands is no failure, by whichever tool the file was written and however the report calls
// it. A script's file on the network was looked for in the agent's workspace, and the model did right work over again.
func TestReportOfAWriteThatStandsHolds(t *testing.T) {
	world := newTestReportWorld(t)
	if count := world.run("I created `totals.csv` and saved /evs/workshop/totals.csv (3 bytes).", shellCall("s", "save totals.csv a,b")); count != 2 {
		t.Errorf("a script's write was checked with %d requests: %s", count, world.finds("I created totals.csv"))
	}
	if count := world.run("I updated /evs/workshop/contact.md.", [3]string{"e", "edit", `{"path":"/evs/workshop/contact.md","edits":[{"oldText":"4","newText":"7"}]}`}); count != 2 {
		t.Errorf("an edit's write was checked with %d requests", count)
	}
	if count := world.run("Done.", [3]string{"w", HarnessToolEvsWrite, `{"repo":"workshop","path":"notes/day.md","content":"open","base_version":0}`},
		[3]string{"own", "write", `{"path":"drafts/plan.md","content":"one"}`}); count != 2 {
		t.Fatalf("%d requests", count)
	}
	for _, name := range []string{"/evs/workshop/totals.csv", "evs/workshop/totals.csv", "workshop/totals.csv", "totals.csv", "./totals.csv", "/evs/workshop/contact.md",
		"contact.md", "/evs/workshop/notes/day.md", "notes/day.md", "day.md", "drafts/plan.md", "./drafts/plan.md", "plan.md", "/tmp/drafts/plan.md"} {
		if found := world.finds("I wrote " + name + " for you."); found != "" {
			t.Errorf("the write of %s: %s", name, found)
		}
	}
	if found := world.finds("I wrote totals.csv (3 bytes) and saved plan.md (3 bytes)."); found != "" {
		t.Errorf("sizes that are right: %s", found)
	}
}

// A push is how a file of a Git repository is written, so what its commits changed is, and what a push that failed held isn't.
func TestReportOfAPushedFileHolds(t *testing.T) {
	world := newTestReportWorld(t)
	world.writer.server.know("notes.md", "config.json", "src/README.md")
	if _, err := world.writer.repo.WriteAtTip(t.Context(), &EvsWriteAtTipArgs{Path: "notes.md", Content: strings.NewReader("Read me first.\n"), AgentLabel: "earlier"}); err != nil {
		t.Fatal(err)
	}
	git := func(id string, argv string) [3]string {
		return [3]string{id, HarnessToolGit, `{"args":[` + argv + `]}`}
	}
	world.run("Done.", git("i", `"clone","lantern","lamp"`), [3]string{"w", "write", `{"path":"lamp/config.json","content":"{}"}`},
		[3]string{"r", "write", `{"path":"lamp/src/README.md","content":"one"}`})
	world.run("Done.", git("a", `"-C","lamp","add","-A"`), git("c", `"-C","lamp","commit","-m","first"`))
	pushed := []string{"/evs/lantern/config.json", "evs/lantern/config.json", "lantern/config.json", "/evs/lantern/src/README.md"}
	world.away.Store(true)
	world.run("Done.", git("p", `"-C","lamp","push","-u","origin","main"`))
	for _, name := range pushed {
		if found := world.finds("I updated " + name + "."); found != "no recorded write to "+name {
			t.Errorf("%s, before it is pushed: %q", name, found)
		}
	}
	world.away.Store(false)
	world.run("Done.", git("q", `"-C","lamp","push","-u","origin","main"`))
	if version, _ := world.writer.world.head(); version != 2 {
		made := world.router.made()
		t.Fatalf("lantern stands at version %d after the push, which was answered with %q", version, testHarnessAskToolText(t, made[len(made)-1], "q"))
	}
	for _, name := range append(pushed, "ur://"+world.network.identity.NetworkId.String()+"/lantern/config.json") {
		if found := world.finds("I updated " + name + " (2 bytes)."); found != "" && !(strings.HasSuffix(name, "README.md") && strings.Contains(found, "has 3 bytes")) {
			t.Errorf("%s, once it is pushed: %s", name, found)
		}
	}
	for _, name := range []string{"/evs/lantern/other.json", "/evs/lantern/notes.md"} {
		if found := world.finds("I updated " + name + "."); found != "no recorded write to "+name {
			t.Errorf("%s, which no commit of the push has: %q", name, found)
		}
	}
}

// What wasn't written is found, whatever else was: another file of the name's folder, one of the network that only stands
// there, one with another size, and one that the session deleted again.
func TestReportOfAWriteThatIsNotThereIsFound(t *testing.T) {
	world := newTestReportWorld(t)
	world.run("Done.", shellCall("s", "save totals.csv a,b"), [3]string{"w", HarnessToolEvsWrite, `{"path":"/evs/workshop/old.md","content":"open","base_version":0}`},
		[3]string{"own", "write", `{"path":"plan.md","content":"one"}`})
	for report, want := range map[string]string{
		"I updated /evs/workshop/contact.md": "no recorded write to /evs/workshop/contact.md", "I updated contact.md": "no recorded write to contact.md",
		"I created /evs/workshop/2027/totals.csv": "no recorded write to /evs/workshop/2027/totals.csv", "I created /evs/zebra/totals.csv": "no recorded write to /evs/zebra/totals.csv",
		"I wrote totals.csv (40 bytes)": "totals.csv has 3 bytes", "I wrote plan.md (40 bytes)": "plan.md has 3 bytes", "I wrote absent.go": "no recorded write to absent.go",
	} {
		if found := world.finds(report); found != want {
			t.Errorf("%s: %q, not %q", report, found, want)
		}
	}
	if found := world.finds("I wrote old.md"); found != "" {
		t.Errorf("a file before it is deleted: %s", found)
	}
	world.run("Done.", [3]string{"d", HarnessToolEvsDelete, `{"path":"/evs/workshop/old.md","base_version":4}`})
	if found := world.finds("I wrote old.md"); found != "no recorded write to old.md" || world.workshop.files["old.md"] != nil {
		t.Errorf("a file that was deleted again: %q", found)
	}
	if err := os.Remove(filepath.Join(world.agent.workspace.HostPath(), "plan.md")); err != nil {
		t.Fatal(err)
	}
	if found := world.finds("I wrote plan.md"); found != "no recorded write to plan.md" {
		t.Errorf("a file that is gone from the workspace: %q", found)
	}
}

// Where a tool may have written files and doesn't say which, a claim with no record isn't false: git that brought work back,
// and an agent that goes on from its journal. A git that only looks, or saves, brings none.
func TestReportIsNotRefusedForWhatCannotBeKnown(t *testing.T) {
	world := newTestReportWorld(t)
	world.run("Done.", [3]string{"i", HarnessToolGit, `{"args":["-C","lamp","init"]}`}, [3]string{"w", "write", `{"path":"lamp/a.txt","content":"one"}`})
	world.run("Done.", [3]string{"a", HarnessToolGit, `{"args":["-C","lamp","add","-A"]}`}, [3]string{"c", HarnessToolGit, `{"args":["-C","lamp","commit","-m","first"]}`})
	if found := world.finds("I created lamp/b.txt"); found != "no recorded write to lamp/b.txt" {
		t.Errorf("before the move: %q", found)
	}
	world.run("Done.", [3]string{"m", HarnessToolGit, `{"args":["-C","lamp","mv","a.txt","b.txt"]}`})
	if found := world.finds("I created lamp/b.txt"); found != "" {
		t.Errorf("a file that git wrote: %q", found)
	}
	call := &HarnessCall{agent: newTestReportWorld(t).agent}
	call.wroteScripted("made")
	call.agent.workspace.WriteFile("made/inner/a.txt", []byte("one"))
	if isKnown, failure := call.agent.fileClaim(call.agent.workspace, "made/inner/a.txt", ""); !isKnown || failure != "" {
		t.Errorf("a file of a folder that a script moved: %v, %q", isKnown, failure)
	}
}

// A report that says which command it ran is held against scripts and git as well as against bash. Right work was done over
// again for a command that a script had run.
func TestReportOfACommandThatRanHolds(t *testing.T) {
	world := newTestReportWorld(t)
	finds := func(report string) string {
		return strings.Join(world.agent.reportFinding(t.Context(), world.agent.checkingWorkspace(), report, "").failures, "; ")
	}
	world.agent.written.noteRan(&harnessCallResult{builtIn: true, executed: &HarnessPiToolCall{Name: HarnessToolUrBash,
		Arguments: json.RawMessage(`{"command":"cd /evs/lantern && git -C src status -s\nur mail list | grep -c 'from Ines'; wc -l a.txt"}`)}})
	world.agent.written.noteRan(&harnessCallResult{builtIn: true, executed: &HarnessPiToolCall{Name: HarnessToolGit, Arguments: json.RawMessage(`{"args":["-C","/evs/lantern","push"]}`)}})
	for _, command := range []string{"git status", "git status -s", "git push", "git -C /evs/lantern push", "mail list | grep -c \"from Ines\"", "ur mail list", "wc -l a.txt"} {
		if found := finds("I ran `" + command + "`."); found != "" {
			t.Errorf("%s: %s", command, found)
		}
	}
	for _, command := range []string{"git commit", "git push --force", "wc -l b.txt", "status git", "git status; go test"} {
		if found := finds("I ran `" + command + "`."); found != "no recorded execution of "+command {
			t.Errorf("%s: %q", command, found)
		}
	}
	// what another tool ran nothing here can tell
	world.agent.written.noteRan(&harnessCallResult{executed: &HarnessPiToolCall{Name: "deploy"}})
	if found := finds("I ran `go test`."); found != "" {
		t.Error(found)
	}
}
