//go:build !ios_extension && !sidecar_http && !js && !windows

// GIT-M13-07's tool tests (DESIGN-COMPUTE §13.6, §7.5): the git tool's details carry status's file list and diff's
// structured diff; output past OutputByteCount is cut and says so; an unsupported command writes nothing and is counted
// by name; a worktree a fetch marked untrusted taints the run before the next command answers; and in a Harness the
// tool serves the local profile alone, R for what writes nothing and W for the rest.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A git tool over a fresh workspace and run, committing as clientId, its remotes refused.
type gitTestToolWorld struct {
	files     *fileCallActivity
	t         *testing.T
	tool      *GitTool
	run       *HarnessRun
	workspace *harnessWorkspace
	store     SidecarStore
}

func newGitTestToolWorld(t *testing.T, settings *GitSettings) *gitTestToolWorld {
	t.Helper()
	instance, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := instance.Store(&testNetworkId)
	if settings == nil {
		settings = DefaultGitSettings()
	}
	settings.Clock = fixedClock{at: time.Unix(1767225600, 0)}
	clientId := NewId()
	counts, err := NewGitUnsupportedCounts(store, settings)
	if err != nil {
		t.Fatal(err)
	}
	tool := &GitTool{
		settings: settings, counts: counts,
		clientOf: func() *Id { return &clientId },
		evsOf: func(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error) {
			return nil, errGitToolRepoUnlisted
		},
	}
	return &gitTestToolWorld{t: t, tool: tool, run: newHarnessTestRun(t, runs, nil), workspace: newHarnessTestWorkspace(t, 64*1024*1024), store: store}
}

// Runs argv through the tool as the loop runs a call, answering its text and details.
func (self *gitTestToolWorld) git(argv ...string) (string, *GitToolDetails) {
	self.t.Helper()
	spec := harnessToolSpecs[HarnessToolGit]
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: "agent one", Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolGit, Workspace: self.workspace})
	args, err := json.Marshal(map[string][]string{"args": argv})
	if err != nil {
		self.t.Fatal(err)
	}
	result, err := harnessRunToolCall(context.Background(), call, spec, self.tool, args, nil)
	if err != nil {
		self.t.Fatalf("git %q: %v", argv, err)
	}
	self.files = result.files
	details := &GitToolDetails{}
	if err := json.Unmarshal(result.result.Details, details); err != nil {
		self.t.Fatalf("git %q's details: %v", argv, err)
	}
	return result.result.Text, details
}

// Writes a file of the workspace.
func (self *gitTestToolWorld) write(name string, content string) {
	self.t.Helper()
	if _, err := self.workspace.WriteFile(name, []byte(content)); err != nil {
		self.t.Fatal(err)
	}
}

func TestToolDetailsForDiffAndStatus(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	if text, details := world.git("-C", "repo", "init"); details.ExitCode != 0 || !strings.Contains(text, "Initialized empty Git repository") {
		t.Fatalf("init: %d: %s", details.ExitCode, text)
	}
	world.write("repo/a.txt", "one\ntwo\nthree\n")
	world.git("add", "-A")
	if text, details := world.git("commit", "-m", "first"); details.ExitCode != 0 || !strings.Contains(text, "(root-commit)") {
		t.Fatalf("commit: %d: %s", details.ExitCode, text)
	}
	world.write("repo/a.txt", "one\nTWO\nthree\n")
	world.write("repo/b.txt", "new\n")
	text, details := world.git("status", "-s")
	if text != " M a.txt\n?? b.txt\n" || details.Status == nil || len(details.Status.Files) != 1 || details.Status.Files[0].Path != "a.txt" ||
		details.Status.Files[0].Worktree != "M" || len(details.Status.Untracked) != 1 || details.Status.Untracked[0] != "b.txt" {
		t.Fatalf("status reads %q with details %+v", text, details.Status)
	}
	text, details = world.git("diff")
	if !strings.Contains(text, "-two\n+TWO\n") || details.Diff == nil || len(details.Diff.Files) != 1 || details.Diff.Files[0].NewPath != "a.txt" ||
		details.Diff.Files[0].Added != 1 || details.Diff.Files[0].Deleted != 1 || len(details.Diff.Files[0].Hunks) != 1 {
		t.Fatalf("diff reads %q with details %+v", text, details.Diff)
	}
	if _, details = world.git("show", "HEAD"); details.Diff == nil || len(details.Diff.Files) != 1 {
		t.Fatalf("show's details: %+v", details)
	}
	// the commit is this sidecar's client's, the agent's name its committer's
	repository, err := OpenGitRepository(context.Background(), &GitOpenArgs{FileSystem: world.fileSystem("repo")})
	if err != nil {
		t.Fatal(err)
	}
	tip, err := repository.refs.ResolveHead()
	if err != nil {
		t.Fatal(err)
	}
	view, err := repository.objects.ReadCommit(context.Background(), *tip)
	if err != nil || !strings.HasPrefix(string(view.Commit.Committer), "agent one <") {
		t.Fatalf("the commit's committer: %q, %v", view.Commit.Committer, err)
	}
	// a second worktree: a command naming none is asked for -C
	world.git("-C", "other", "init")
	if _, err := world.tool.worktreeOf(world.workspace, &GitParsedArgs{Command: "status", Args: []string{"status"}}); !errors.Is(err, errGitToolWhichWorktree) ||
		err.Error() != "fatal: not a git repository: name the worktree with -C, which is one of other and repo" {
		t.Fatalf("a command naming no worktree among two: %v", err)
	}
}

// SKL-19. In a workspace without a worktree, git names the repositories that it could clone. A flag that it lacks is
// answered with the ones there are, and one that only has less of the history come is no reason to refuse a clone.
func TestGitToolSaysWhatThereIs(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	network := newTestHarnessNamedNetwork("lantern", "house")
	world.tool.harness = &Harness{network: network, clock: RealClock{}}
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, AgentName: "agent one", Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolGit, Workspace: world.workspace})
	_, err := harnessRunToolCall(context.Background(), call, harnessToolSpecs[HarnessToolGit], world.tool, []byte(`{"args":["status"]}`), nil)
	if want := "fatal: not a git repository, and the workspace holds none: git clone <repository> comes first. Your person's are lantern"; !errors.Is(err, errGitToolWhichWorktree) || err.Error() != want {
		t.Errorf("git status answered %v, not %q", err, want)
	}
	// one whose writer this device can't tell yet may be Git's, and where none is Git's the answer has where the files are
	for mode, want := range map[string]string{"": "Your person's are house and lantern", scriptRefModeFile: "Your person's files are in no Git repository: read and write them in /evs/house and /evs/lantern"} {
		network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
			remotes := map[Id]EvsRepoRemote{}
			for repoId := range kinds {
				remotes[repoId] = EvsRepoRemote{RefMode: mode}
			}
			return remotes
		}
		if _, err := harnessRunToolCall(context.Background(), call, harnessToolSpecs[HarnessToolGit], world.tool, []byte(`{"args":["status"]}`), nil); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("git status with repositories of %q answered %v, not %q", mode, err, want)
		}
	}
	text, details := world.git("clone", "--mirror", "lantern")
	if details.ExitCode != 129 || !strings.HasPrefix(text, "git clone: '--mirror' is not supported by ur git; supported: clone ") || !strings.Contains(text, "--branch <branch>") {
		t.Errorf("git clone --mirror answered %d: %s", details.ExitCode, text)
	}
	for _, argv := range [][]string{{"--depth=1"}, {"--depth", "1", "-q", "--single-branch", "--branch", "main"}} {
		parsed, err := gitParseArgs(append(append([]string{"clone"}, argv...), "ur://orchard/lantern", "lamp"))
		if err != nil || gitCloneDirectory(parsed.Args) != "lamp" || slices.Contains(parsed.Args, "1") {
			t.Errorf("git clone %q: %+v, %v", argv, parsed, err)
			continue
		}
		if want := "git clone: went on without --depth" + map[bool]string{true: " and --single-branch"}[2 < len(argv)] + ": the whole history comes\n"; parsed.Note() != want {
			t.Errorf("git clone %q says %q", argv, parsed.Note())
		}
	}
	if command, at := gitRemoteWord([]string{"clone", "--depth", "1", "lantern"}); command != "clone" || at != 3 {
		t.Errorf("the repository of a clone is word %d", at)
	}
}

// The file system of a workspace directory.
func (self *gitTestToolWorld) fileSystem(name string) GitFileSystem {
	self.t.Helper()
	fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(self.workspace, name)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { closeFileSystem() })
	return fileSystem
}

func TestOutputCapSaysCut(t *testing.T) {
	for _, vector := range []struct {
		stdout, stderr string
		limit          int
		wantOut        string
		wantErr        string
		cut            bool
	}{
		{stdout: "a\n", stderr: "b\n", limit: 4, wantOut: "a\n", wantErr: "b\n"},
		{stdout: "one\ntwo\nthree\n", limit: 9, wantOut: "one\ntwo\n[output cut: 8 of 14 bytes shown]\n", cut: true},
		{stdout: "one\n", stderr: "warning: one\nwarning: two\n", limit: 18, wantOut: "one\n", wantErr: "warning: one\n[output cut: 17 of 30 bytes shown]\n", cut: true},
	} {
		stdout, stderr, cut := gitCapOutput(vector.stdout, vector.stderr, vector.limit, nil)
		if stdout != vector.wantOut || stderr != vector.wantErr || cut != vector.cut {
			t.Errorf("%q %q at %d: %q %q %v", vector.stdout, vector.stderr, vector.limit, stdout, stderr, cut)
		}
	}
	settings := DefaultGitSettings()
	settings.OutputByteCount = 256
	world := newGitTestToolWorld(t, settings)
	world.git("-C", "repo", "init")
	long := strings.Repeat("a line of the file, long enough to fill the cap soon\n", 40)
	world.write("repo/long.txt", long)
	world.git("add", "-A")
	world.git("commit", "-m", "long")
	world.write("repo/long.txt", strings.ToUpper(long))
	text, details := world.git("diff")
	if !details.Cut || len(text) > 256+64 || !strings.Contains(text, "[output cut: ") || !strings.HasSuffix(text, " bytes shown]\n") {
		t.Fatalf("a diff past the cap: cut %v, %d bytes: %q", details.Cut, len(text), text)
	}
}

// An unsupported command answers the supported ones, writes nothing and counts its name alone; a worktree marked
// untrusted taints the run before the next command answers.
func TestGitToolRefusalsWriteNothing(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.git("-C", "repo", "init")
	world.write("repo/a.txt", "a\n")
	world.git("add", "-A")
	world.git("commit", "-m", "first")
	before := gitTestTreeOf(t, filepath.Join(world.workspace.HostPath(), "repo"))
	for _, argv := range [][]string{{"rebase", "-i", "HEAD~1"}, {"rebase", "main"}, {"-c", "core.hooksPath=x", "commit", "-m", "x"}, {"commit", "--no-verify", "-m", "x"}} {
		text, details := world.git(argv...)
		if !strings.Contains(text, "not supported by ur git; supported: ") || details.ExitCode == 0 || details.Unsupported == "" {
			t.Fatalf("%q answered %d: %q", argv, details.ExitCode, text)
		}
	}
	if after := gitTestTreeOf(t, filepath.Join(world.workspace.HostPath(), "repo")); after != before {
		t.Fatalf("a refused command wrote:\n%s\n---\n%s", before, after)
	}
	counts, err := world.tool.counts.Read()
	if err != nil || len(counts) != 1 || counts[0].Name != "rebase" || counts[0].Count != 2 {
		t.Fatalf("the counts: %+v, %v", counts, err)
	}
	if world.run.Tainted() {
		t.Fatal("a refusal tainted the run")
	}
	if err := gitMarkUntrusted(world.fileSystem("repo")); err != nil {
		t.Fatal(err)
	}
	world.git("status")
	if !world.run.Tainted() {
		t.Fatal("a command on a worktree an untrusted push filled left the run untainted")
	}
}

// Every file under dir, by path and content, .git's index and refs among them.
func gitTestTreeOf(t *testing.T, dir string) string {
	t.Helper()
	lines := []string{}
	err := filepath.Walk(dir, func(name string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		content, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(dir, name)
		lines = append(lines, relative+" "+string(content))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// In a Harness the tool serves the local profile alone, built in, but in the measured guest's build, whose enclave
// profile has git too (harnessFileProfiles); each call's tier is R where it writes nothing, W otherwise; a call in the
// enclave profile's run is refused before it runs where the tool serves the local profile alone.
func TestGitToolTierInAHarness(t *testing.T) {
	spec := harnessToolSpecs[HarnessToolGit]
	if spec == nil || !spec.BuiltIn || !slices.Equal(spec.Profiles, harnessFileProfiles()) || !slices.Contains(spec.Profiles, HarnessProfileLocal) {
		t.Fatalf("the git tool's registration: %+v", spec)
	}
	desktop := *spec
	desktop.Profiles = []HarnessProfile{HarnessProfileLocal}
	spec = &desktop
	harness := &Harness{network: newHarnessTestNetwork()}
	registry := newHarnessToolRegistry(harness, map[string]*HarnessToolSpec{HarnessToolGit: spec})
	tool, _, ok := registry.Tool(HarnessToolGit, HarnessProfileLocal)
	if !ok {
		t.Fatal("the local profile has no git tool")
	}
	if _, _, ok := registry.Tool(HarnessToolGit, HarnessProfileEnclave); ok {
		t.Fatal("the enclave profile has the bundled git tool")
	}
	if tool.Mode() != HarnessToolSequential || tool.Tier() != HarnessToolTierWrite {
		t.Fatalf("mode %s, tier %s", tool.Mode(), tool.Tier())
	}
	runTier := tool.(HarnessRunTier)
	for args, tier := range map[string]string{
		`{"args":["status"]}`: HarnessToolTierRead, `{"args":["log","-3"]}`: HarnessToolTierRead,
		`{"args":["diff","--staged"]}`: HarnessToolTierRead, `{"args":["grep","x"]}`: HarnessToolTierRead,
		`{"args":["branch"]}`: HarnessToolTierRead, `{"args":["stash","list"]}`: HarnessToolTierRead,
		`{"args":["branch","topic"]}`: HarnessToolTierWrite, `{"args":["commit","-m","x"]}`: HarnessToolTierWrite,
		`{"args":["push"]}`: HarnessToolTierWrite, `{"args":["merge","x"]}`: HarnessToolTierWrite,
		`{"args":["rebase"]}`: HarnessToolTierWrite, `{"args":"status"}`: HarnessToolTierWrite, `{}`: HarnessToolTierWrite,
	} {
		if got := runTier.RunTier(nil, []byte(args)); got != tier {
			t.Errorf("%s: tier %s, want %s", args, got, tier)
		}
	}
	for args, want := range map[string]bool{`{"args":["clone","ur://orchard/lantern"]}`: true, `{"args":["fetch"]}`: true, `{"args":["pull"]}`: false,
		`{"args":["commit","-m","clone"]}`: false, `{"args":["worktree","add","clone"]}`: false, `{}`: false,
		// what git doesn't take opens nothing: the agent reads what there is, and no word of a plan (SKL-19)
		`{"args":["clone","--mirror","ur://orchard/lantern"]}`: true, `{"args":["rebase","main"]}`: true} {
		if tool.(harnessFetchingTool).fetches([]byte(args)) != want {
			t.Errorf("%s only fetches: want %v", args, want)
		}
	}
	call := NewHarnessCall(&HarnessCallArgs{Profile: HarnessProfileEnclave, ToolCallId: "c", ToolName: HarnessToolGit})
	if _, err := harnessRunToolCall(context.Background(), call, spec, tool, []byte(`{"args":["status"]}`), nil); !errors.Is(err, ErrHarnessToolOutsideProfile) {
		t.Fatalf("a call in the enclave profile: %v", err)
	}
}
