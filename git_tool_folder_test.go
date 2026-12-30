//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The git tool over a network with a Git repository, lantern, and a repository of files, house.
func newGitTestFolderWorld(t *testing.T) (*gitTestToolWorld, *testHarnessNamedNetwork) {
	t.Helper()
	world := newGitTestToolWorld(t, nil)
	network := newTestHarnessNamedNetwork("lantern", "house")
	world.tool.harness = &Harness{network: network, clock: RealClock{}}
	return world, network
}

// Begins a history in a folder of the workspace, as a clone of the network's repository name.
func (self *gitTestToolWorld) clone(network *testHarnessNamedNetwork, name string, folder string) {
	self.t.Helper()
	if _, err := InitGitRepository(self.t.Context(), &GitInitArgs{FileSystem: self.fileSystem(folder), Settings: self.tool.settings, Remote: EvsRepoIdUrl(network.identity, network.repoNamed(self.t, name))}); err != nil {
		self.t.Fatal(err)
	}
}

// What the tool answers a call that a script runs from folder, "" for a call of the model's own.
func (self *gitTestToolWorld) answer(folder string, argv ...string) (string, error) {
	self.t.Helper()
	ctx := context.Background()
	if folder != "" {
		ctx = WithHarnessScriptFolder(ctx, folder)
		argv = harnessScriptGitWords(ctx, append([]string{"git"}, argv...))[1:]
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: "agent one", Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolGit, Workspace: self.workspace})
	args, err := json.Marshal(map[string][]string{"args": argv})
	if err != nil {
		self.t.Fatal(err)
	}
	result, err := harnessRunToolCall(ctx, call, harnessToolSpecs[HarnessToolGit], self.tool, args, nil)
	if err != nil {
		return "", err
	}
	return result.result.Text, nil
}

// SKL-19. Git run from a folder of the network runs in the workspace's clone of that repository and nowhere else: in the one
// worktree that there was, a script that went to a repository of files would have committed another project's changes.
func TestGitRunsInTheFolderThatIsNamed(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	want := func(answer string, err error, sentinel error, words string) {
		t.Helper()
		if !errors.Is(err, sentinel) || !strings.Contains(err.Error(), words) {
			t.Errorf("answered %q, %v; want %q", answer, err, words)
		}
	}
	text, err := world.answer("/evs/lantern", "status")
	want(text, err, errGitToolFolder, "has none: git clone lantern, then git -C")
	world.clone(network, "lantern", "lamp")
	world.write("lamp/a.txt", "one\n")
	for _, folder := range []string{"/evs/lantern", "evs/lantern", "/evs/id:" + network.repoNamed(t, "lantern").String()} {
		if text, err := world.answer("", "-C", folder, "status", "-s"); err != nil || text != "?? a.txt\n" {
			t.Errorf("git -C %s status: %q, %v", folder, text, err)
		}
	}
	if text, err := world.answer("/evs/lantern", "add", "-A"); err != nil || text != "" {
		t.Errorf("git add from /evs/lantern: %q, %v", text, err)
	}
	for _, one := range []struct {
		folder, words string
		sentinel      error
	}{
		{folder: "/evs/house", sentinel: errGitToolFiles, words: "/evs/house is a repository of files, and git doesn't run on it here"},
		{folder: "/evs/lantern/src", sentinel: errGitToolFolder, words: "git -C lamp, with paths from there"},
		{folder: "/evs/lantern@draft", sentinel: errGitToolFolder, words: "git -C lamp, with paths from there"},
		{folder: "/evs", sentinel: errGitToolFolder, words: "and /evs isn't in it: git -C lamp"},
		{folder: "/tmp/garden", sentinel: errGitToolFolder, words: "and /tmp/garden isn't in it: git -C lamp"},
		{folder: "/evs/zebra", sentinel: ErrRepoNameUnknown, words: "no repository has this name or id"},
	} {
		for _, argv := range [][]string{{"init"}, {"commit", "-m", "Initial"}} {
			text, err := world.answer(one.folder, argv...)
			want(text, err, one.sentinel, one.words)
		}
	}
	if text, err := world.answer("", "-C", "lamp", "log"); err != nil || !strings.Contains(text, "does not have any commits yet") {
		t.Errorf("a commit from another folder went into the clone: %q, %v", text, err)
	}
	// from the script's own first folder git works as it does for the model itself
	if text, err := world.answer("/tmp", "commit", "-m", "first"); err != nil || !strings.Contains(text, "(root-commit)") {
		t.Errorf("git commit from /tmp: %q, %v", text, err)
	}
	world.clone(network, "lantern", "second")
	text, err = world.answer("/evs/lantern", "status")
	want(text, err, errGitToolFolder, "git -C lamp or -C second")
}

// A write by way of a folder of the network is a write to each of the checks before it, and needs a plan as any does.
func TestGitFolderIsReadBeforeItIsJudged(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	world.clone(network, "lantern", "lamp")
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolGit, Workspace: world.workspace})
	for args, want := range map[string]struct {
		tier    string
		fetches bool
	}{
		`{"args":["-C","/evs/lantern","status"]}`:           {tier: HarnessToolTierRead},
		`{"args":["-C","/evs/lantern","commit","-m","x"]}`:  {tier: HarnessToolTierWrite},
		`{"args":["-C","/evs/lantern","push"]}`:             {tier: HarnessToolTierWrite},
		`{"args":["-C","/evs/lantern","fetch"]}`:            {tier: HarnessToolTierWrite, fetches: true},
		`{"args":["-C","/evs/house","commit","-m","none"]}`: {tier: HarnessToolTierWrite},
	} {
		if tier, fetches := world.tool.RunTier(call, []byte(args)), world.tool.fetches([]byte(args)); tier != want.tier || fetches != want.fetches {
			t.Errorf("%s: tier %s, only fetches %v; want %+v", args, tier, fetches, want)
		}
	}
}

// The folder that a script went to is git's, but for a clone's, and for a command that names its own.
func TestScriptGitTakesItsFolder(t *testing.T) {
	ctx := WithHarnessScriptFolder(t.Context(), "/evs/lantern")
	for line, want := range map[string]string{
		"git status": "git -C /evs/lantern status", "git --no-pager log": "git -C /evs/lantern --no-pager log", "jj st": "jj -C /evs/lantern st",
		"git clone lantern": "git clone lantern", "jj git clone lantern": "jj git clone lantern", "jj git fetch": "jj -C /evs/lantern git fetch",
		"git -C lamp status": "git -C lamp status", "git": "git", "mail list": "mail list",
	} {
		if words := harnessScriptGitWords(ctx, strings.Fields(line)); !slices.Equal(words, strings.Fields(want)) {
			t.Errorf("%s runs as %q, not %q", line, words, want)
		}
	}
	for _, folder := range []string{"", harnessShellFolder} {
		if words := harnessScriptGitWords(WithHarnessScriptFolder(t.Context(), folder), []string{"git", "status"}); len(words) != 2 {
			t.Errorf("from %q it runs as %q", folder, words)
		}
	}
}

// A history begun in the workspace is no repository of the person's, and the answer says so.
func TestGitInitSaysWhoseItIs(t *testing.T) {
	world, _ := newGitTestFolderWorld(t)
	if text, err := world.answer("", "init"); err != nil || !strings.HasPrefix(text, "Initialized empty Git repository in ") || !strings.Contains(text, "in your workspace alone, and no repository of your person's") {
		t.Errorf("git init: %q, %v", text, err)
	}
	parsed := &GitParsedArgs{Command: "clone", Args: []string{"clone", "ur://orchard/lantern", "lamp"}}
	if note := world.tool.placeNote(WithHarnessScriptFolder(t.Context(), "/tmp"), parsed, "lamp"); note != "lamp is in your workspace, which a script sees through git alone: git -C lamp <command>\n" {
		t.Errorf("a script's clone: %q", note)
	}
	if note := world.tool.placeNote(t.Context(), parsed, "lamp"); note != "" {
		t.Errorf("a clone of the model's own: %q", note)
	}
}
