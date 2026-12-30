//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent with the tools of files, and scripts over the repository of files workshop.
type testReportWorld struct {
	*harnessTestWorld
	t        *testing.T
	agent    *harnessAgent
	workshop *harnessTestEvsRepo
}

func newTestReportWorld(t *testing.T) *testReportWorld {
	t.Helper()
	writer, network := newGitTestFolderNetwork(t)
	workshopId := network.repoNamed(t, "house")
	network.names[workshopId] = "workshop"
	shell := &testHarnessShell{repoId: workshopId}
	specs := map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec(), HarnessToolGit: testGitFolderSpec(writer)}
	for _, name := range []string{"read", "write", "edit", HarnessToolEvsRead, HarnessToolEvsWrite, HarnessToolEvsDelete, HarnessToolEvsList} {
		specs[name] = harnessToolSpecs[name]
	}
	world := &testReportWorld{harnessTestWorld: newHarnessTestWorld(t, nil, specs, &HarnessArgs{Network: network}), t: t, workshop: network.repos[workshopId]}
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
	return strings.Join(self.agent.reportFinding(self.t.Context(), self.agent.checkingWorkspace(), report, "").failures, "; ")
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
