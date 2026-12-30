//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A Harness over a network that its person calls plum-home, with two named repositories and an agent that holds tools.
type harnessPlacesTestWorld struct {
	*harnessDesignTestWorld
	family, club         Id
	familyFiles, clubber *harnessTestEvsRepo
	// The folders that the run's scripts made, nil for none.
	folders HarnessScriptFolders
}

func newHarnessPlacesTestWorld(t *testing.T) *harnessPlacesTestWorld {
	network := newHarnessTestNetwork()
	world := &harnessPlacesTestWorld{harnessDesignTestWorld: newHarnessDesignTestWorld(t, network, nil, nil)}
	world.family, world.familyFiles = network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	world.club, world.clubber = network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{world.family: "family", world.club: "club"}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		remotes := map[Id]EvsRepoRemote{}
		for repoId := range kinds {
			remotes[repoId] = EvsRepoRemote{Url: "ur://plum-home/id:" + repoId.String()}
		}
		return remotes
	}
	world.familyFiles.put("visits.md", "one\ntwo\nthree\n", network.identity.SidecarId, &EvsPushProvenance{})
	world.familyFiles.put("2026/plan.md", "a plan\n", network.identity.SidecarId, &EvsPushProvenance{})
	return world
}

// Runs a tool that an agent holding tools calls.
func (self *harnessPlacesTestWorld) agentCall(t *testing.T, tools []string, name string, args string) (*HarnessToolResult, error) {
	t.Helper()
	spec := harnessToolSpecs[name]
	tool, err := spec.New(self.harness)
	if err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: "researcher", Profile: HarnessProfileLocal, ToolCallId: "call_1", ToolName: name, Workspace: newHarnessTestWorkspace(t, 1024*1024)})
	call.agent = &harnessAgent{harness: self.harness, spec: &HarnessAgentSpec{Tools: tools}, strength: HarnessStrengthStrong, profile: HarnessProfileLocal}
	call.memory().madeFolders(self.folders)
	ran, err := harnessRunToolCall(t.Context(), call, spec, tool, []byte(args), nil)
	if err != nil {
		return nil, err
	}
	return ran.result, nil
}

// Every way that a tool wrote the file, and that a model wrote it, reads the one file (CO-253).
func TestHarnessEvsReadTakesEveryNameOfAFile(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	network, family := world.network.identity.NetworkId.String(), world.family.String()
	for _, args := range []map[string]string{
		{"path": "/evs/family/visits.md"},
		{"path": "ur://plum-home/id:" + family + "/visits.md"},
		{"path": "ur://" + network + "/id:" + family + "/visits.md"},
		{"repo": family, "path": "visits.md"},
		{"repo": strings.ReplaceAll(family, "-", ""), "path": "/visits.md"},
		{"repo": "family", "path": "./visits.md"},
		{"repo": "family", "path": "/evs/family/visits.md"},
		{"repo": "/evs/family/visits.md"},
	} {
		encoded, _ := json.Marshal(args)
		result, err := world.call(t, HarnessToolEvsRead, string(encoded))
		if err != nil {
			t.Errorf("%s: %v", encoded, err)
			continue
		}
		read := &harnessEvsReadOut{}
		envelope := harnessDesignTestEnvelope(t, result, read)
		if read.Repo != "family" || read.Path != "/evs/family/visits.md" || read.Content != "one\ntwo\nthree\n" || envelope.Source != "evs:"+family || read.Time != ToolTimeText(testHarnessTime) {
			t.Errorf("%s: %s", encoded, result.Text)
		}
	}
	for args, want := range map[string]error{
		`{"path":"visits.md"}`: ErrEvsPlaceRepo, `{"repo":"club","path":"/evs/family/visits.md"}`: ErrEvsPlaceTwice, `{"repo":"zebra","path":"visits.md"}`: ErrRepoNameUnknown,
		`{"path":"/evs/family/../club/a.md"}`: ErrEvsPlacePath,
	} {
		if _, err := world.call(t, HarnessToolEvsRead, args); !errors.Is(err, want) {
			t.Errorf("%s: %v; want %v", args, err, want)
		}
	}
	if _, err := world.call(t, HarnessToolEvsRead, `{"path":"ur://fig-home/family/visits.md"}`); err == nil || !strings.Contains(err.Error(), "ur://"+network) {
		t.Errorf("another network's address: %v", err)
	}
}

func TestHarnessEvsListAnswersWhatOtherToolsTake(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	family := world.family.String()
	for args, want := range map[string]string{
		`{"path":"2026/","repo":"` + family + `"}`: "/evs/family/2026", `{"path":"ur://plum-home/id:` + family + `"}`: "/evs/family",
		`{"path":"/evs/family/2026"}`: "/evs/family/2026", `{"repo":"family"}`: "/evs/family",
	} {
		result, err := world.call(t, HarnessToolEvsList, args)
		if err != nil {
			t.Errorf("%s: %v", args, err)
			continue
		}
		out := &harnessEvsListOut{}
		harnessDesignTestEnvelope(t, result, out)
		if out.Repo != "family" || out.Path != want || len(out.Entries) == 0 {
			t.Errorf("%s: %s", args, result.Text)
		}
	}
	// the network's own folder lists its repositories, by the names that each tool takes
	for _, args := range []string{`{"path":"/evs"}`, `{}`} {
		result, err := world.call(t, HarnessToolEvsList, args)
		if err != nil {
			t.Fatalf("%s: %v", args, err)
		}
		out := &harnessEvsListOut{}
		harnessDesignTestEnvelope(t, result, out)
		names := []string{}
		for _, entry := range out.Entries {
			names = append(names, entry.Name)
		}
		slices.Sort(names)
		if out.Path != "/evs" || !slices.Equal(names, []string{"club", "family"}) {
			t.Errorf("%s: %s", args, result.Text)
		}
	}
	result, err := world.call(t, HarnessToolEvsRepos, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	repos := &harnessEvsReposOut{}
	harnessDesignTestEnvelope(t, result, repos)
	for _, repo := range repos.Repos {
		if repo.Repo == "" || repo.Path != "/evs/"+repo.Repo || repo.Url != "ur://plum-home/id:"+repo.Id {
			t.Errorf("a repository: %+v", repo)
		}
		for _, name := range []string{repo.Repo, repo.Path, repo.Id, repo.Url} {
			encoded, _ := json.Marshal(map[string]string{"repo": name})
			if _, err := world.call(t, HarnessToolEvsList, string(encoded)); err != nil {
				t.Errorf("evs_repos answers %s, which evs_list refuses: %v", name, err)
			}
		}
	}
}

func TestHarnessEvsWriteNamesOneFileOfTheMainVersion(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	result, err := world.call(t, HarnessToolEvsWrite, `{"path":"/evs/family/new.md","content":"hello","base_version":0}`)
	if err != nil {
		t.Fatal(err)
	}
	out := &harnessEvsWriteOut{}
	envelope := harnessDesignTestEnvelope(t, result, out)
	if out.Repo != "family" || out.Path != "/evs/family/new.md" || envelope.Source != "evs:"+world.family.String() || world.familyFiles.files["new.md"] == nil {
		t.Errorf("the write: %s", result.Text)
	}
	start := world.family.String()[:8]
	for args, want := range map[string]error{
		`{"path":"/evs/family@draft/new.md","content":"x","base_version":0}`: ErrEvsPlaceRef, `{"path":"/evs","content":"x","base_version":0}`: ErrEvsPlaceRepo,
	} {
		if _, err := world.call(t, HarnessToolEvsWrite, args); !errors.Is(err, want) {
			t.Errorf("%s: %v; want %v", args, err, want)
		}
	}
	if _, err := world.call(t, HarnessToolEvsDelete, `{"repo":"`+start+`","path":"visits.md","base_version":3}`); err == nil || world.familyFiles.files["visits.md"] == nil {
		t.Errorf("a deletion took the start of an id: %v", err)
	}
}

// A deletion takes one file, by its own name: a folder would take what a person's approval guards with it.
func TestHarnessEvsDeleteTakesNoFolder(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	// one that a person is asked for, too: they would allow more than they read
	world.familyFiles.put(".ur/steps.md", "one\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	for args, want := range map[string]error{
		`{"path":"/evs/family/.ur","base_version":3}`:  ErrEvsDeleteFolder,
		`{"path":"/evs/family/2026","base_version":3}`: ErrEvsDeleteFolder, `{"path":"/evs/family/2026/","base_version":3}`: ErrEvsPlaceFolder,
		`{"path":"/evs/family/visits.md/","base_version":3}`: ErrEvsPlaceFolder, `{"repo":"/evs/family/2026/","path":"","base_version":3}`: ErrEvsPlaceFolder,
	} {
		if _, err := world.call(t, HarnessToolEvsDelete, args); !errors.Is(err, want) {
			t.Errorf("%s: %v; want %v", args, err, want)
		}
	}
	if len(world.familyFiles.writes) != 0 || len(world.network.effects) != 0 {
		t.Error("a folder was deleted, or the person was asked for it")
	}
	if _, err := world.call(t, HarnessToolEvsDelete, `{"path":"/evs/family/visits.md","base_version":3}`); err != nil {
		t.Errorf("a file: %v", err)
	}
}

// read and ls of a path of the network go the way of evs_read and evs_list, where the agent holds those.
func TestHarnessReadAndLsTakeThePathsOfTheNetwork(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	held := []string{"read", "ls", HarnessToolEvsRead, HarnessToolEvsList}
	result, err := world.agentCall(t, held, "read", `{"path":"ur://plum-home/id:`+world.family.String()+`/visits.md","offset":2,"limit":1}`)
	if err != nil {
		t.Fatal(err)
	}
	read := &harnessEvsReadOut{}
	harnessDesignTestEnvelope(t, result, read)
	if read.Path != "/evs/family/visits.md" || !strings.HasPrefix(read.Content, "two") || strings.Contains(read.Content, "one") {
		t.Errorf("read: %s", result.Text)
	}
	if result, err = world.agentCall(t, held, "ls", `{"path":"/evs/family"}`); err != nil || !strings.Contains(result.Text, "visits.md") {
		t.Errorf("ls: %+v, %v", result, err)
	}
	for _, name := range []string{"read", "ls"} {
		if _, err := world.agentCall(t, []string{"read", "ls"}, name, `{"path":"/evs/family/visits.md"}`); err == nil {
			t.Errorf("%s reached the network's files for an agent that isn't given evs_read", name)
		}
	}
	// outside a turn there is no evs_write for them to become (harness_places_write.go)
	for _, one := range [][2]string{{"write", `{"path":"/evs/family/visits.md","content":"x"}`}, {"edit", `{"path":"/evs/family/visits.md","edits":[{"oldText":"one","newText":"x"}]}`}} {
		if _, err := world.agentCall(t, append(held, one[0], HarnessToolEvsWrite), one[0], one[1]); err == nil || !strings.Contains(err.Error(), "evs_write") {
			t.Errorf("%s: %v", one[0], err)
		}
	}
	if len(world.familyFiles.writes) != 0 {
		t.Error("a tool of the workspace wrote the network's file")
	}
}

func TestHarnessNearestNamesAFileOfTheNetwork(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	_, err := world.agentCall(t, nil, "ls", `{"path":"family"}`)
	if err == nil || !strings.Contains(err.Error(), "/evs/family") {
		t.Errorf("ls of a repository's name: %v", err)
	}
}

// git clone takes a repository as evs_repos names it, and as models guess (the evals of 2026-12-29).
func TestGitCloneTakesARepositorysNameOrId(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	tool := &GitTool{harness: world.harness}
	family := world.family.String()
	address := EvsRepoIdUrl(world.network.identity, world.family)
	for _, one := range []struct{ argv, want []string }{
		{argv: []string{"clone", family}, want: []string{"clone", address, "family"}},
		{argv: []string{"clone", "-b", "main", family}, want: []string{"clone", "-b", "main", address, "family"}},
		{argv: []string{"clone", "family", "there"}, want: []string{"clone", address, "there"}},
		{argv: []string{"clone", "/evs/family"}, want: []string{"clone", address, "family"}},
		{argv: []string{"clone", "id:" + strings.ReplaceAll(family, "-", "")}, want: []string{"clone", address, "family"}},
		{argv: []string{"-C", "src", "clone", "family"}, want: []string{"-C", "src", "clone", address, "family"}},
		{argv: []string{"clone", "ur://<net>/id:" + family}, want: []string{"clone", address, "family"}},
		{argv: []string{"clone", "ur://<net>/id:family"}, want: []string{"clone", address, "family"}},
		{argv: []string{"init", "family"}, want: []string{"-C", "family", "init"}},
		// what stays as it is: an address, an outside host's and every other command
		{argv: []string{"clone", address}, want: []string{"clone", address}},
		{argv: []string{"clone", "https://git.plum.example/family"}, want: []string{"clone", "https://git.plum.example/family"}},
		{argv: []string{"clone", "git@git.plum.example:family"}, want: []string{"clone", "git@git.plum.example:family"}},
		{argv: []string{"log", "family"}, want: []string{"log", "family"}},
	} {
		encoded, _ := json.Marshal(map[string][]string{"args": one.argv})
		if argv, err := tool.argv(nil, encoded); err != nil || !slices.Equal(argv, one.want) {
			t.Errorf("git %q runs %q, %v; want %q", one.argv, argv, err, one.want)
		}
	}
	for _, repository := range []string{"zebra", "ur://fig-home/family"} {
		encoded, _ := json.Marshal(map[string][]string{"args": {"clone", repository}})
		if argv, err := tool.argv(nil, encoded); !IsEvsPlaceError(err) {
			t.Errorf("git clone %s runs %q, %v", repository, argv, err)
		}
	}
	// a flag that isn't there is what is refused, and no word after it is taken for a repository
	flagged := []string{"clone", "--config", "core.pager=less", "family"}
	encoded, _ := json.Marshal(map[string][]string{"args": flagged})
	argv, err := tool.argv(nil, encoded)
	unsupported := (*GitUnsupportedError)(nil)
	if _, parseErr := gitParseArgs(argv); err != nil || !slices.Equal(argv, flagged) || !errors.As(parseErr, &unsupported) || unsupported.Flag != "--config" {
		t.Errorf("git %q runs %q, %v", flagged, argv, err)
	}
	// a repository of files is answered with its folder
	remotes := world.network.remotes
	world.network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		held := remotes(kinds)
		for repoId, remote := range held {
			remote.RefMode = scriptRefModeFile
			held[repoId] = remote
		}
		return held
	}
	for _, repository := range []string{"family", address} {
		encoded, _ := json.Marshal(map[string][]string{"args": {"clone", repository}})
		if argv, err := tool.argv(nil, encoded); !errors.Is(err, errGitToolFiles) || !strings.Contains(err.Error(), "/evs/family is a repository of files") {
			t.Errorf("git clone %s of a repository of files runs %q, %v", repository, argv, err)
		}
	}
}
