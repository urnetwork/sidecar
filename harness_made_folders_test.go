//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// The folders that a run's scripts made, by the id of their repository.
type testMadeFolders map[string][]string

func (self testMadeFolders) Paths(repoId string) []string { return self[repoId] }

// Each file tool of a run finds an empty folder that its scripts made, and none of another run does.
func TestEveryToolOfARunFindsAMadeFolder(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	held := []string{"read", "ls", "grep", HarnessToolEvsRead, HarnessToolEvsList, HarnessToolEvsWrite, HarnessToolEvsDelete}
	for _, args := range []string{`{"path":"/evs/family/garden/new"}`, `{"path":"/evs/family/garden"}`} {
		for _, name := range []string{HarnessToolEvsList, HarnessToolEvsRead, "ls", "read"} {
			if _, err := world.agentCall(t, held, name, args); err == nil {
				t.Errorf("%s %s finds a folder that nobody made", name, args)
			}
		}
	}
	world.folders = testMadeFolders{world.family.String(): {"2026/new", "garden/new"}}
	names := func(name string, args string) string {
		result, err := world.agentCall(t, held, name, args)
		if err != nil {
			t.Errorf("%s %s: %v", name, args, err)
			return ""
		}
		out := &harnessEvsListOut{}
		harnessDesignTestEnvelope(t, result, out)
		shown := []string{}
		for _, entry := range out.Entries {
			shown = append(shown, entry.Name+" "+entry.Kind)
		}
		return strings.Join(shown, ", ")
	}
	for args, want := range map[string]string{
		`{"path":"/evs/family"}`: "2026 directory, garden directory, visits.md file", `{"path":"/evs/family/2026"}`: "new directory, plan.md file",
		`{"path":"/evs/family/garden"}`: "new directory", `{"path":"/evs/family/garden/new"}`: "", `{"path":"/evs/club"}`: "",
	} {
		for _, name := range []string{HarnessToolEvsList, "ls", HarnessToolEvsRead, "read"} {
			if got := names(name, args); got != want {
				t.Errorf("%s %s shows %q, want %q", name, args, got, want)
			}
		}
	}
	if _, err := world.agentCall(t, held, HarnessToolEvsList, `{"path":"/evs/family/gard"}`); err == nil {
		t.Error("the start of a made folder's name is listed")
	}
	if _, err := world.agentCall(t, held, HarnessToolEvsWrite, `{"path":"/evs/family/garden/new","content":"x","base_version":0}`); !errors.Is(err, errHarnessPlaceFolder) {
		t.Errorf("a file in the folder's place: %v", err)
	}
	if _, err := world.agentCall(t, held, HarnessToolEvsDelete, `{"path":"/evs/family/garden/new","base_version":3}`); !errors.Is(err, ErrEvsDeleteFolder) {
		t.Errorf("a deletion of the folder: %v", err)
	}
	if len(world.familyFiles.writes) != 0 {
		t.Error("something was written")
	}
	if _, err := world.agentCall(t, held, HarnessToolEvsWrite, `{"path":"/evs/family/garden/new/plan.md","content":"x","base_version":0}`); err != nil || len(world.familyFiles.writes) != 1 {
		t.Errorf("a file in the folder: %v", err)
	}
	ctx := t.Context()
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal})
	call.agent = &harnessAgent{harness: world.harness}
	call.memory().madeFolders(world.folders)
	ctx = WithHarnessScriptFolder(harnessCallContext(ctx, call), "/evs/family/garden")
	for name, want := range map[string]bool{"/evs/family/garden/new": true, "new": true, "new/": true, "old": false, "/evs/family/visits.md": false, "/evs/nobody/new": false} {
		if harnessNamesMadeFolder(ctx, name) != want {
			t.Errorf("a search of %s takes it for a made folder: %t", name, !want)
		}
	}
}

// What the shell answers of its folders is given to the run's next script, and to no other agent's.
func TestShellGivesTheRunsFoldersToItsNextScript(t *testing.T) {
	shell, network, _ := newTestHarnessShell()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: shell.spec()}, &HarnessArgs{Network: network})
	for range 2 {
		agent := world.agent(t, nil)
		world.router.script(harnessToolsCall(shellCall("a", "mkdir garden")), harnessToolsCall(shellCall("b", "cd /tmp")), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "make a folder")
		harnessAwaitIdle(t, agent)
	}
	if len(shell.folders) != 4 || shell.folders[0] != nil || shell.folders[1] == nil || shell.folders[2] != nil || shell.folders[3] == nil {
		t.Errorf("the scripts were given %v", shell.folders)
	}
}
