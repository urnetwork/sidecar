//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// SKL-19. A search that finds nothing says where it looked, and which repositories there are.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A network whose person has given names to repositories.
type testHarnessNamedNetwork struct {
	*harnessTestNetwork
	names map[Id]string
}

func (self *testHarnessNamedNetwork) repoNames(context.Context) (map[Id]string, error) {
	return self.names, nil
}

func newTestHarnessNamedNetwork(names ...string) *testHarnessNamedNetwork {
	network := &testHarnessNamedNetwork{harnessTestNetwork: newHarnessTestNetwork(), names: map[Id]string{}}
	for _, name := range names {
		repoId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
		network.names[repoId] = name
	}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		remotes := map[Id]EvsRepoRemote{}
		for repoId := range kinds {
			mode := "file"
			if network.names[repoId] == "lantern" || network.names[repoId] == "boat" {
				mode = scriptRefModeGit
			}
			remotes[repoId] = EvsRepoRemote{Url: EvsRepoIdUrl(network.identity, repoId), RefMode: mode}
		}
		return remotes
	}
	return network
}

func (self *testHarnessNamedNetwork) repoNamed(t *testing.T, name string) Id {
	t.Helper()
	for repoId, held := range self.names {
		if held == name {
			return repoId
		}
	}
	t.Fatalf("no repository %q", name)
	return Id{}
}

// A search that finds nothing says where it looked and which repositories there are, only those the call may read.
func TestSearchesThatFindNothingSayWhereTheyLooked(t *testing.T) {
	network := newTestHarnessNamedNetwork("house", "club", "secret plans")
	network.policy(true, protocol.AclAction_ACL_ACTION_READ, network.repoNamed(t, "secret plans"), true)
	harness := &Harness{settings: DefaultHarnessSettings(), network: network, clock: RealClock{}}
	harness.tools = newHarnessToolRegistry(harness, map[string]*HarnessToolSpec{HarnessToolUrBash: {
		Name: HarnessToolUrBash, Profiles: []HarnessProfile{HarnessProfileLocal},
		New: func(*Harness) (HarnessTool, error) { return &harnessTestTool{name: HarnessToolUrBash}, nil },
	}})
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	own := newHarnessTestRun(t, runs, nil)
	run := func(name string, args string) string {
		t.Helper()
		tool, err := harnessToolSpecs[name].New(harness)
		if err != nil {
			t.Fatal(err)
		}
		call := NewHarnessCall(&HarnessCallArgs{Run: own, Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: name, Workspace: workspace})
		result, err := tool.Execute(harnessCallContext(t.Context(), call), "c", []byte(args), func(*HarnessToolUpdate) {})
		if err != nil {
			t.Fatalf("%s %s: %v", name, args, err)
		}
		testHarnessAnswer(name, result)
		if strings.Contains(result.Text, "secret plans") {
			t.Errorf("%s %s names a repository that it may not read: %q", name, args, result.Text)
		}
		return result.Text
	}
	const repos = "/evs/club and /evs/house"
	for _, c := range []struct{ name, args, want string }{
		{name: "find", args: `{"pattern":"*washing*"}`,
			want: "No files found matching pattern\nLooked only in the workspace, which is empty. Your person's repositories are " + repos + ", whose names everywhere:true searches too"},
		{name: "grep", args: `{"pattern":"washing machine"}`,
			want: "No matches found\nLooked only in the workspace, which is empty. Your person's repositories are " + repos + ", which ur_bash searches: grep -rin <word> /evs"},
	} {
		if text := run(c.name, c.args); text != c.want {
			t.Errorf("%s %s answered %q, not %q", c.name, c.args, text, c.want)
		}
	}
	const inside = "To look inside files, use ur_bash: grep -ril <word> /evs"
	for _, c := range []struct {
		args string
		want []string
	}{
		{args: `{"everywhere":true,"pattern":"*washing*"}`, want: []string{"No files found matching pattern",
			"Looked at the names of files in the workspace, which is empty, and in " + repos + ".", inside}},
		{args: `{"everywhere":true,"query":"washing machine OR warranty OR guarantee OR manufacturer"}`, want: []string{"No files found matching pattern",
			"Every word of the query has to fit, with OR between them too: try one word at a time.",
			"Looked at the names of files in the workspace, which is empty, and in " + repos + ".", inside}},
	} {
		if text := run("find", c.args); !strings.HasPrefix(text, strings.Join(c.want, "\n")) {
			t.Errorf("find %s answered %q, not %q", c.args, text, c.want)
		}
	}
	if _, err := workspace.WriteFile("src/light.go", []byte("package light\n")); err != nil {
		t.Fatal(err)
	}
	if text := run("grep", `{"pattern":"warranty","path":"src"}`); !strings.Contains(text, `Looked only in "src" of the workspace.`) {
		t.Errorf("a search of one folder answered %q", text)
	}
	agent := &harnessAgent{harness: harness}
	call := NewHarnessCall(&HarnessCallArgs{Run: own, Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: "ls", Workspace: workspace})
	call.agent = agent
	if text := harnessEmptyFolderText(harnessCallContext(t.Context(), call), "."); text != "(empty directory)\nYour person's repositories are not in the workspace: "+repos {
		t.Errorf("ls of an empty workspace answers %q", text)
	}
	if text := harnessEmptyFolderText(harnessCallContext(t.Context(), call), "src"); text != "(empty directory)" {
		t.Errorf("ls of an empty folder answers %q", text)
	}
	// with nothing more to tell, no words more
	alone := &harnessEmptySearch{workspace: workspace, folder: ".", names: true, query: "light"}
	if lines := alone.lines(context.Background()); len(lines) != 0 {
		t.Errorf("a search of everything there is adds %q", lines)
	}
}

// The repositories that an answer names are written as the tools take them: by name, and by id where a name isn't one's
// own.
func TestReadableReposAreWrittenAsToolsTakeThem(t *testing.T) {
	network := newTestHarnessNamedNetwork("notes", "notes", "team/plans", "", "lantern")
	vaultId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_VAULT)
	hidden, _ := network.addRepo(protocol.RepoKind_REPO_KIND_SECRET)
	network.names[hidden] = "passwords"
	places := harnessPlacesOf(t.Context(), network, testHarnessTime)
	names, ids := []string{}, 0
	for _, repoId := range places.readableIds() {
		if name := places.Repo(repoId); name == "id:"+repoId.String() {
			ids += 1
		} else {
			names = append(names, name)
		}
		if repoId == hidden {
			t.Error("a repository that no tool opens is named")
		}
	}
	shown := evsShownName(network.repoNamed(t, "team/plans"), "team/plans")
	if ids != 4 || !slices.Equal(names, []string{"lantern", shown}) || !slices.Contains(places.readableFolders(), "/evs/id:"+vaultId.String()) {
		t.Errorf("the repositories: %q and %d by their ids", names, ids)
	}
	if clonable := harnessGitFolders(context.Background(), network, testHarnessTime); !slices.Equal(clonable, []string{"/evs/lantern"}) {
		t.Errorf("git can clone %q", clonable)
	}
}
