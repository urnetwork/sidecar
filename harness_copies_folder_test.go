//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

// SHL-14. A file that was changed in its place is added, committed and pushed without a word of where: git takes the one
// worktree that the run has, also beside a clone that nothing was changed in, and says which.
func TestGitWithoutAFolderTakesTheOneThatIsChanged(t *testing.T) {
	for _, isCloned := range []bool{false, true} {
		world := newTestCopiesWorld(t, false)
		agent := world.worker("first")
		if isCloned {
			if cloned := agent.git("clone", "boat"); !strings.Contains(cloned, "is your clone of /evs/boat") {
				t.Fatalf("the clone: %q", cloned)
			}
		}
		agent.call("edit", map[string]any{"path": "/evs/boat/README.md", "edits": []map[string]string{{"oldText": "first", "newText": "twice"}}})
		for _, step := range []struct {
			argv []string
			want string
		}{
			{[]string{"add", "README.md"}, "[sidecar] in /evs/boat\n"},
			{[]string{"commit", "-m", "Say it twice"}, "1 file changed"},
			{[]string{"push"}, "main -> main"},
		} {
			if text := agent.git(step.argv...); !strings.Contains(text, step.want) || !strings.Contains(text, "[sidecar] in /evs/boat\n") {
				t.Errorf("a clone %v: git %q: %q", isCloned, step.argv, text)
			}
		}
		if world.version() != 3 {
			t.Errorf("a clone %v: evs is at version %d after the push", isCloned, world.version())
		}
		if text := agent.git("-C", "/evs/boat", "push"); !strings.HasSuffix(text, "[sidecar] Nothing was pushed: /evs/boat has no commit that isn't there already, and no file in it has changed.\n") {
			t.Errorf("a push of nothing: %q", text)
		}
	}
}

// Git doesn't know why it finds no change. Where a change of the run was refused, the answer says that.
func TestGitThatDoesNothingSaysWhatWasRefused(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	agent.git("-C", "/evs/boat", "status")
	refused := func(id string, file string) *harnessScriptedCall {
		return harnessToolsCall([3]string{id, "edit", `{"path":"/evs/boat/` + file + `","edits":[{"oldText":"no such words","newText":"others"}]}`})
	}
	git := func(id string, args string) *harnessScriptedCall {
		return harnessToolsCall([3]string{id, HarnessToolGit, `{"args":` + args + `}`})
	}
	world.router.script(refused("e1", "README.md"), git("g1", `["add","README.md"]`), git("g2", `["commit","-am","Say it twice"]`), git("g3", `["push"]`),
		refused("e2", "src/lamp.txt"), git("g4", `["push"]`), harnessTextCall("Done."), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Say it twice.")
	harnessAwaitIdle(t, agent)
	made := world.router.made()
	for id, want := range map[string]string{
		"g1": "Nothing was added: README.md is as it was. Your change of README.md at turn 1 wasn't made",
		"g2": "Nothing was committed: no file in /evs/boat has changed. Your change of README.md at turn 1 wasn't made",
		"g3": "Nothing was pushed: /evs/boat has no commit that isn't there already, and no file in it has changed. Your change of README.md at turn 1 wasn't made",
		"g4": "2 changes that you tried there weren't made, the last at turn 5",
	} {
		if text := testHarnessAskToolText(t, made[len(made)-1], id); !strings.Contains(text, want) {
			t.Errorf("%s: %q", id, text)
		}
	}
	// what was tried in another repository says nothing of this one
	if held := agent.HarnessAgent.(*harnessAgent).runMemory(agent.HarnessAgent.(*harnessAgent).run.runId).openIn("/evs/boa"); len(held) != 0 {
		t.Errorf("another repository has %d", len(held))
	}
}

// An address of a network that isn't here: nothing is cloned, and the repository that there is stands in its place already.
func TestACloneOfAnotherNetworkSaysWhereTheRepositoryIs(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	if text := agent.git("clone", "ur://nowhere/boat"); !strings.Contains(text, "nothing was cloned: no network here is called \"nowhere\". The repository is /evs/boat, and git works there: git -C /evs/boat status") {
		t.Errorf("a clone of another network's: %q", text)
	}
}

// The file tools say that they take the network's files where they do.
func TestFileToolsSayThatTheyTakePlaces(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	harness := world.worker("first").HarnessAgent.(*harnessAgent).harness
	for _, name := range []string{"read", "write", "edit"} {
		tool, err := harnessToolSpecs[name].New(harness)
		if err != nil {
			t.Fatal(err)
		}
		if schema := string(tool.Schema()); !strings.Contains(schema, `: in your workspace, or /evs/<name>/<file>"`) || strings.Contains(schema, "relative to") {
			t.Errorf("%s: %s", name, schema)
		}
	}
	if schema := string(harnessFileSchema(harnessReadSchema, false)); schema != harnessReadSchema {
		t.Errorf("an enclave's: %s", schema)
	}
}
