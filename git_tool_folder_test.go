//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The git tool over the network of newGitTestFolderNetwork.
func newGitTestFolderWorld(t *testing.T) (*gitTestToolWorld, *testHarnessNamedNetwork) {
	t.Helper()
	world := newGitTestToolWorld(t, nil)
	writer, network := newGitTestFolderNetwork(t)
	world.tool.harness = &Harness{network: network, clock: RealClock{}}
	world.tool.evsOf = func(context.Context, *HarnessCall, *GitRemoteUrl) (*EvsClient, error) { return writer.test.client, nil }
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
	result, err := self.result(folder, argv...)
	if err != nil {
		return "", err
	}
	return result.Text + result.diagnostics + result.said, nil
}

func (self *gitTestToolWorld) result(folder string, argv ...string) (*HarnessToolResult, error) {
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
		return nil, err
	}
	return result.result, nil
}

// SKL-19, SHL-14. Git run from a folder of the network runs in the run's own copy of that repository and nowhere else: in the
// one clone that there was, a script that went to another repository would have committed another project's changes.
func TestGitRunsInTheFolderThatIsNamed(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	world.clone(network, "lantern", "lamp")
	world.write("lamp/a.txt", "one\n")
	beside := "[sidecar] lamp, another copy of the same repository, holds 1 changed file that isn't committed\n"
	for _, folder := range []string{"/evs/lantern", "evs/lantern", "/evs/id:" + network.repoNamed(t, "lantern").String(), "ur://lantern"} {
		if text, err := world.answer("", "-C", folder, "status", "-s"); err != nil || text != beside {
			t.Errorf("git -C %s status: %q, %v", folder, text, err)
		}
	}
	if text, err := world.answer("/evs/lantern", "add", "-A"); err != nil || text != "[sidecar] Nothing was added: no file in /evs/lantern has changed.\n" {
		t.Errorf("git add from /evs/lantern: %q, %v", text, err)
	}
	for _, one := range []struct {
		folder, words string
		sentinel      error
	}{
		{folder: "/evs/lantern/src", words: "fatal: cannot change to '/evs/lantern/src': No such file or directory"},
		{folder: "/evs/lantern@draft", sentinel: errGitToolRef, words: "git switch"},
		{folder: "/evs", sentinel: errGitToolWhichWorktree, words: "fatal: not a git repository. Your clone is /tmp/lamp, and your person's Git repository is /evs/lantern: git -C /tmp/lamp commit -m Initial"},
		{folder: "/evs/zebra", sentinel: ErrRepoNameUnknown, words: `no repository has the name or id "zebra": there are`},
	} {
		text, err := world.answer(one.folder, "commit", "-m", "Initial")
		if err == nil || one.sentinel != nil && !errors.Is(err, one.sentinel) || !strings.Contains(err.Error(), one.words) {
			t.Errorf("from %s it answered %q, %v; want %q", one.folder, text, err, one.words)
		}
	}
	if text, err := world.answer("", "-C", "lamp", "log"); err != nil || !strings.Contains(text, "does not have any commits yet") {
		t.Errorf("a commit from another folder went into the clone: %q, %v", text, err)
	}
	if text, err := world.answer("/tmp/lamp", "add", "-A"); err != nil || text != "[sidecar] staged 1 file, 1 line: a.txt\n" {
		t.Errorf("git add from the clone: %q, %v", text, err)
	}
	if text, err := world.answer("/tmp/lamp", "commit", "-m", "first"); err != nil || !strings.Contains(text, "(root-commit)") {
		t.Errorf("git commit from the clone: %q, %v", text, err)
	}
	if text, err := world.answer("/evs/lantern", "commit", "-m", "none"); err != nil || !strings.HasSuffix(text, "[sidecar] Nothing was committed: no file in /evs/lantern has changed.\n") {
		t.Errorf("a commit of nothing: %q, %v", text, err)
	}
}

// Where the run has one worktree, a clone or a working copy, a command without a folder means it, and of several the only one
// with changes that nobody else has. Else the answer has the whole call for one that has some.
func TestGitRunsInTheOneClone(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	world.clone(network, "lantern", "lamp")
	world.write("lamp/a.txt", "one\n")
	for _, folder := range []string{"", "/tmp"} {
		if text, err := world.answer(folder, "status", "-s"); err != nil || text != "?? a.txt\n" {
			t.Errorf("git status from %q: %q, %v", folder, text, err)
		}
	}
	world.clone(network, "lantern", "second")
	if text, err := world.answer("", "status", "-s"); err != nil || !strings.HasPrefix(text, "?? a.txt\n[sidecar] in /tmp/lamp\n") {
		t.Errorf("git status beside an untouched clone: %q, %v", text, err)
	}
	if text, err := world.answer("", "-C", "/evs/lantern", "status", "-s"); err != nil || !strings.Contains(text, "holds 1 changed file") {
		t.Errorf("git status in the working copy: %q, %v", text, err)
	}
	if text, err := world.answer("", "add", "a.txt"); err != nil || text != "[sidecar] in /tmp/lamp\n[sidecar] staged 1 file, 1 line: a.txt\n" {
		t.Errorf("git add beside an untouched working copy: %q, %v", text, err)
	}
	world.write("second/b.txt", "two\n")
	if text, err := world.answer("", "commit", "-m", "both of them"); !errors.Is(err, errGitToolWhichWorktree) || !strings.Contains(err.Error(), "Your clones are lamp and second") ||
		!strings.HasSuffix(err.Error(), "git -C lamp commit -m 'both of them'") {
		t.Errorf("git commit beside two changed clones: %q, %v", text, err)
	}
}

// SKL-19. Where the run has no worktree and the agent reaches one Git repository, git without a folder means that one, and says
// first where it ran. With none, with more, from a script and in a workspace that is named, the answer is what there is.
func TestGitRunsInTheOnlyRepository(t *testing.T) {
	const only = "[sidecar] in /evs/plum, the only Git repository here\n"
	newWorld := func(modes map[string]string) (*gitTestToolWorld, *testHarnessNamedNetwork) {
		world, network := newGitTestFolderWorld(t)
		network.names[network.repoNamed(t, "lantern")] = "plum"
		network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
			remotes := map[Id]EvsRepoRemote{}
			for repoId := range kinds {
				remotes[repoId] = EvsRepoRemote{RefMode: modes[network.names[repoId]]}
			}
			return remotes
		}
		return world, network
	}
	oneModes := map[string]string{"house": scriptRefModeFile, "plum": scriptRefModeGit}
	for name, one := range map[string]struct {
		modes  map[string]string
		clones []string
		folder string
		argv   []string
		want   string
		refuse string
	}{
		"none":                      {modes: map[string]string{"house": scriptRefModeFile, "plum": scriptRefModeFile}, argv: []string{"status"}, refuse: "Your person's files are in no Git repository"},
		"one":                       {argv: []string{"status", "-s"}, want: only},
		"one, by its words":         {argv: []string{"status"}, want: only + "On branch main\n"},
		"two":                       {modes: map[string]string{"house": scriptRefModeGit, "plum": scriptRefModeGit}, argv: []string{"commit", "-m", "Tar"}, refuse: "git -C /evs/house commit -m Tar"},
		"one that may be git's":     {modes: map[string]string{"house": scriptRefModeFile}, argv: []string{"status"}, refuse: "fatal: not a git repository"},
		"one beside a clone":        {clones: []string{"lamp"}, argv: []string{"status", "-s"}, want: "?? a.txt\n"},
		"one beside two clones":     {clones: []string{"lamp", "oar"}, argv: []string{"status", "-s"}, refuse: "Your clones are lamp and oar, and your person's Git repository is /evs/plum"},
		"the workspace by itself":   {argv: []string{"-C", "/tmp", "status"}, refuse: "Your person's Git repository is /evs/plum: git -C /evs/plum status"},
		"a script's own folder":     {folder: "/tmp", argv: []string{"status"}, refuse: "Your person's Git repository is /evs/plum: git -C /evs/plum status"},
		"a history of its own":      {argv: []string{"init", "shelf"}, want: "Initialized empty Git repository in "},
		"a folder that isn't there": {argv: []string{"-C", "deep", "log"}, want: "fatal: not a git repository"},
		"what isn't there to pick":  {argv: []string{"add", "mast.txt"}, want: only + "fatal: pathspec 'mast.txt' did not match any files\n"},
	} {
		if one.modes == nil {
			one.modes = oneModes
		}
		world, network := newWorld(one.modes)
		for _, clone := range one.clones {
			world.clone(network, "plum", clone)
			world.write(clone+"/a.txt", "one\n")
		}
		text, err := world.answer(one.folder, one.argv...)
		if one.refuse != "" && (err == nil || !strings.Contains(err.Error(), one.refuse)) || one.refuse == "" && (err != nil || !strings.HasPrefix(text, one.want)) {
			t.Errorf("%s: %q, %v", name, text, err)
		}
		if only := strings.HasPrefix(one.want, only); only != (len(harnessCopiesOf(world.workspace)) == 1) {
			t.Errorf("%s: %d working copies", name, len(harnessCopiesOf(world.workspace)))
		}
	}
	// from then on it is the run's one worktree, and a push is a write to each of the checks before it
	world, _ := newWorld(oneModes)
	for _, want := range []string{only, "[sidecar] in /evs/plum\n"} {
		if text, err := world.answer("", "status", "-s"); err != nil || text != want {
			t.Errorf("git status: %q, %v; want %q", text, err, want)
		}
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolGit, Workspace: world.workspace})
	if tier := world.tool.RunTier(call, []byte(`{"args":["push"]}`)); tier != HarnessToolTierWrite {
		t.Errorf("a push without a folder is of tier %s", tier)
	}
}

// What scripts call /tmp is the workspace: git works in the folder there that is named, by its whole path or by going to it,
// and a clone stands where its directory says.
func TestGitRunsInTheFolderOfScripts(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	world.clone(network, "lantern", "lamp")
	world.clone(network, "lantern", "second")
	world.write("lamp/src/a.txt", "one\n")
	for _, one := range []struct {
		folder string
		argv   []string
		want   string
	}{
		{folder: "/tmp/lamp", argv: []string{"status", "-s"}, want: "?? src/\n"},
		{argv: []string{"-C", "/tmp/lamp", "status", "-s"}, want: "?? src/\n"},
		{folder: "/tmp", argv: []string{"-C", "/tmp/second", "status", "-s"}, want: "[sidecar] lamp, another copy of the same repository, holds 1 changed file that isn't committed\n"},
		{folder: "/tmp/new", argv: []string{"init"}, want: "Initialized empty Git repository in new/.git/\n[sidecar] made the Git repository /tmp/new, which has no commit yet\n[sidecar] This is in your workspace alone: your person has no new repository. Only they make one, with ur repo create new --git. Tell them in your last message\n"},
	} {
		if text, err := world.answer(one.folder, one.argv...); err != nil || text != one.want {
			t.Errorf("from %q git %v: %q, %v", one.folder, one.argv, text, err)
		}
	}
	for _, folder := range []string{"/tmp/lamp/src", "lamp/src"} {
		if text, err := world.answer("", "-C", folder, "status", "-s"); err != nil || text != "?? ./\n" {
			t.Errorf("git -C %s: %q, %v", folder, text, err)
		}
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolGit, Workspace: world.workspace})
	url := EvsRepoIdUrl(network.identity, network.repoNamed(t, "lantern"))
	for args, want := range map[string][]string{
		`{"args":["clone","lantern","/tmp/work"]}`:                     {"clone", url, "work"},
		`{"args":["clone","/evs/lantern","/tmp/work"]}`:                {"clone", url, "work"},
		`{"args":["-C","/tmp/deep","clone","lantern"]}`:                {"-C", "deep", "clone", url, "lantern"},
		`{"args":["-C","/tmp/deep","clone","lantern","/tmp/work"]}`:    {"clone", url, "work"},
		`{"args":["clone","ur://lantern","--branch","main","/tmp/x"]}`: {"clone", url, "--branch", "main", "x"},
		`{"args":["init","garden"]}`:                                   {"-C", "garden", "init"},
		`{"args":["-C","deep","init","garden"]}`:                       {"-C", "deep/garden", "init"},
		`{"args":["-C","deep","init","/tmp/garden"]}`:                  {"-C", "garden", "init"},
		`{"args":["init","lantern"]}`:                                  {"-C", "lantern", "init"},
		`{"args":["init","/evs/lantern"]}`:                             {"-C", harnessCopyFolder(network.repoNamed(t, "lantern")), "init"},
		`{"args":["-C","/evs/lantern","-C","src","log"]}`:              {"-C", harnessCopyFolder(network.repoNamed(t, "lantern")) + "/src", "log"},
		`{"args":["-C","deep","-C","/tmp/x","log"]}`:                   {"-C", "x", "log"},
		`{"args":["-C","/evs/house","clone","lantern"]}`:               {"clone", url, "lantern"},
		`{"args":["-C","/tmp","status"]}`:                              {"status"},
	} {
		if argv, err := world.tool.argv(call, []byte(args)); err != nil || !slices.Equal(argv, want) {
			t.Errorf("%s is read as %q, %v", args, argv, err)
		}
	}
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
		"git -C lamp status": "git -C /evs/lantern -C lamp status", "git": "git", "mail list": "mail list",
	} {
		if words := harnessScriptGitWords(ctx, strings.Fields(line)); !slices.Equal(words, strings.Fields(want)) {
			t.Errorf("%s runs as %q, not %q", line, words, want)
		}
	}
	if words := harnessScriptGitWords(WithHarnessScriptFolder(t.Context(), "/tmp/deep"), []string{"git", "clone", "lantern"}); !slices.Equal(words, []string{"git", "-C", "/tmp/deep", "clone", "lantern"}) {
		t.Errorf("a clone from a folder of the workspace runs as %q", words)
	}
	for _, folder := range []string{"", harnessShellFolder} {
		if words := harnessScriptGitWords(WithHarnessScriptFolder(t.Context(), folder), []string{"git", "status"}); len(words) != 2 {
			t.Errorf("from %q it runs as %q", folder, words)
		}
	}
}

// A history begun in the workspace is no repository of the person's, and the answer says so, with who makes one.
func TestGitInitSaysWhoseItIs(t *testing.T) {
	world, _ := newGitTestFolderWorld(t)
	if text, err := world.answer("", "init"); err != nil || !strings.HasPrefix(text, "Initialized empty Git repository in ") || !strings.HasSuffix(text, "Only they make one, with ur repo create and its name. Tell them in your last message\n") {
		t.Errorf("git init: %q, %v", text, err)
	}
	if text, err := world.answer("", "init", "/evs/attic"); !errors.Is(err, ErrGitInitNeedsPerson) || !strings.HasPrefix(err.Error(), `nothing was made: there is no repository "attic". There are `) ||
		!strings.HasSuffix(err.Error(), "Then ask them in your last message to run: ur repo create attic --git") {
		t.Errorf("a new repository: %q, %v", text, err)
	}
}
