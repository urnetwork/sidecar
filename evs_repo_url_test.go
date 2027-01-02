//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The same repo kind can hold either signed mode. A new repo still has a URL before any read of main.
func TestEvsRepoRemotesUseSignedMain(t *testing.T) {
	for _, test := range []struct {
		mode protocol.EvsRefMode
		want string
	}{
		{mode: protocol.EvsRefMode_EVS_REF_GIT, want: "git"},
		{mode: protocol.EvsRefMode_EVS_REF_FILE, want: "file"},
	} {
		world := newEvsTestWorld(t)
		world.mode = test.mode
		world.push(&evsTestChange{path: "example", content: []byte("verified")})
		reader := world.reader(t, world.signer.sidecarId)
		hosted := &Sidecar{identity: reader.client.args.Identity().clone()}
		unread := evsTestId("another readable repo")
		kinds := map[Id]protocol.RepoKind{
			world.repoId: protocol.RepoKind_REPO_KIND_GENERAL,
			unread:       protocol.RepoKind_REPO_KIND_GENERAL,
		}
		before := hosted.EvsRepoRemotes(reader.client, kinds)
		want := "ur://" + hosted.identity.NetworkId.String() + "/id:" + world.repoId.String()
		if len(before) != 2 || before[world.repoId] != (EvsRepoRemote{Url: want}) || before[unread].RefMode != "" {
			t.Fatalf("before reading main: %v", before)
		}
		if _, _, err := evsTestRead(t, reader, world, "example"); err != nil {
			t.Fatal(err)
		}
		after := hosted.EvsRepoRemotes(reader.client, kinds)
		if len(after) != 2 || after[world.repoId] != (EvsRepoRemote{Url: want, RefMode: test.want}) || after[unread] != before[unread] {
			t.Fatalf("after reading %s main: %v", test.want, after)
		}
		encoded, err := json.Marshal(after[world.repoId])
		if err != nil || string(encoded) != "{\"url\":\""+want+"\",\"ref_mode\":\""+test.want+"\"}" {
			t.Fatalf("remote: %s, %v", encoded, err)
		}
		hosted.identity.Generation++
		if changed := hosted.EvsRepoRemotes(reader.client, kinds); changed[world.repoId] != before[world.repoId] {
			t.Fatalf("another generation supplied a mode: %v", changed)
		}
		hosted.identity.Generation--
		// what was read of the head goes, and its signed pin still tells the mode
		reader.client.forgetRefHead(world.repoId, world.refId, 1)
		if forgotten := hosted.EvsRepoRemotes(reader.client, kinds); forgotten[world.repoId] != after[world.repoId] {
			t.Fatalf("the pin of %s main supplied no mode: %v", test.want, forgotten)
		}
	}
}

// Only a matching live row can replace the canonical selector. The host has no EVS client.
func TestEvsRepoRemotesUseHostedName(t *testing.T) {
	networkId := testConfigId("hosted network")
	repoId := evsTestId("general")
	hosted := newLabelTestSidecar(t, networkId,
		NetworkLabelRow{Root: "other.example", NetworkId: networkId, Label: "wrong-root"},
		NetworkLabelRow{Root: testLabelRoot, NetworkId: testConfigId("different"), Label: "wrong-network"})
	hosted.settings.UserRoot = testLabelRoot
	hosted.identity = &SidecarIdentity{NetworkId: networkId}
	table, err := hosted.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	view := &harnessSidecarNetwork{sidecar: hosted}
	kinds := map[Id]protocol.RepoKind{
		repoId:               protocol.RepoKind_REPO_KIND_GENERAL,
		evsTestId("config"):  protocol.RepoKind_REPO_KIND_CONFIG,
		evsTestId("secret"):  protocol.RepoKind_REPO_KIND_SECRET,
		evsTestId("unknown"): protocol.RepoKind_REPO_KIND_UNSPECIFIED,
		evsTestId("future"):  protocol.RepoKind(-1),
	}
	check := func(want string) {
		t.Helper()
		got := view.EvsRepoRemotes(kinds)
		remote, ok := got[repoId]
		if !ok || len(got) != 1 || remote.RefMode != "" || remote.Url != "ur://"+want+"/id:"+repoId.String() {
			t.Fatalf("listing for %q: %v", want, got)
		}
		parsed, err := ParseGitRemoteUrl(remote.Url)
		if err != nil || parsed.Network != want || parsed.RepoId != repoId {
			t.Fatalf("remote %q: %+v, %v", remote.Url, parsed, err)
		}
		name, err := EvsGitRemoteRepo(remote.Url)
		if err != nil || name != want+"/id:"+repoId.String() {
			t.Fatalf("helper rejected %q: %q, %v", remote.Url, name, err)
		}
		raw, err := json.Marshal(remote)
		if err != nil || string(raw) != "{\"url\":\""+remote.Url+"\"}" {
			t.Fatalf("unverified mode must be absent: %s, %v", raw, err)
		}
	}
	check(networkId.String())
	row := NetworkLabelRow{Root: testLabelRoot, NetworkId: networkId, LegacyName: "legacy", RetiringAliases: []string{"previous"}}
	if err := table.SetNetwork(row); err != nil {
		t.Fatal(err)
	}
	check(networkId.String())
	row.Alias = testDaemonAliasB
	if err := table.SetNetwork(row); err != nil {
		t.Fatal(err)
	}
	check(testDaemonAliasB)
	row.Label = testDaemonLabelB
	if err := table.SetNetwork(row); err != nil {
		t.Fatal(err)
	}
	check(testDaemonLabelB)
	hosted.settings.UserRoot = ""
	check(networkId.String())
}

// Opening a locked label table did not establish that the network is unnamed.
func TestEvsRepoRemotesWithholdUnreadableName(t *testing.T) {
	id := testConfigId("locked")
	hosted, instance, _, _ := newTestDnsLabelsSidecar(t, id, &DnsZone{NetworkId: id, Root: testLabelRoot, Version: 1})
	hosted.settings.UserRoot = testLabelRoot
	hosted.identity = &SidecarIdentity{NetworkId: id}
	instance.Lock()
	repoId := evsTestId("readable")
	kinds := map[Id]protocol.RepoKind{repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	remote := hosted.EvsRepoRemotes(nil, kinds)[repoId]
	if raw, err := json.Marshal(remote); err != nil || string(raw) != "{}" {
		t.Fatalf("locked table supplied metadata: %s, %v", raw, err)
	}
}

// evs_repos in the Harness (§16.5, owner decision 819 (c)): each readable repo but the config repo carries the URL the
// network's own label gives, or its canonical id without one, which git-remote-ur's parser and the daemon's Git resolver
// take back, and main's mode where the network holds it; a repo with no main yet carries the URL alone and an offline
// network neither. Only the named, readable rows' remotes are asked, so the config repo, a secret repo and an
// unreadable repo never carry one even where a network offers it. Each row is MCP's byte for byte
// (TestEvsReposUrlAndMode in mcp).
func TestHarnessEvsReposUrlAndMode(t *testing.T) {
	networkId := testConfigId("evs_repos network")
	hosted := newLabelTestSidecar(t, networkId)
	hosted.settings.UserRoot = testLabelRoot
	hosted.identity = &SidecarIdentity{NetworkId: networkId}
	table, err := hosted.NetworkLabels()
	if err != nil {
		t.Fatal(err)
	}
	network := newHarnessTestNetwork()
	network.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId()}
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	gitId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	fileId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	noMainId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	configId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_CONFIG)
	secretId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_SECRET)
	unreadableId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.refused[protocol.AclAction_ACL_ACTION_READ] = map[Id]bool{unreadableId: true}
	network.refused[protocol.AclAction_ACL_ACTION_WRITE] = map[Id]bool{fileId: true}
	modes := map[Id]string{gitId: "git", fileId: "file", configId: "file", unreadableId: "git"}
	offline := false
	asked := []map[Id]protocol.RepoKind{}
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		asked = append(asked, maps.Clone(kinds))
		if offline {
			return nil
		}
		remotes := hosted.EvsRepoRemotes(nil, kinds)
		for repoId, remote := range remotes {
			remote.RefMode = modes[repoId]
			remotes[repoId] = remote
		}
		// a network that offers more than it was asked for
		for _, repoId := range []Id{configId, secretId, unreadableId} {
			remotes[repoId] = EvsRepoRemote{Url: (&GitRemoteUrl{Network: networkId.String(), RepoId: repoId}).String(), RefMode: modes[repoId]}
		}
		return remotes
	}
	row := func(repoId Id, kind string, write bool, url string, mode string) string {
		text := `{"repo":"id:` + repoId.String() + `","path":"/evs/id:` + repoId.String() + `","id":"` + repoId.String() + `","kind":"` + kind + `","write":` + strconv.FormatBool(write)
		if url != "" {
			text += `,"url":"` + url + `"`
		}
		if mode != "" {
			text += `,"ref_mode":"` + mode + `"`
		}
		return text + `}`
	}
	check := func(name string) {
		t.Helper()
		result, err := world.call(t, HarnessToolEvsRepos, `{}`)
		if err != nil {
			t.Fatal(err)
		}
		out := &struct {
			Repos []json.RawMessage `json:"repos"`
		}{}
		harnessDesignTestEnvelope(t, result, out)
		rows := map[string]bool{}
		for _, raw := range out.Repos {
			rows[string(raw)] = true
		}
		url := func(repoId Id) string {
			if name == "" {
				return ""
			}
			return "ur://" + name + "/id:" + repoId.String()
		}
		mode := func(repoId Id) string {
			if name == "" {
				return ""
			}
			return modes[repoId]
		}
		want := []string{
			row(gitId, "general", true, url(gitId), mode(gitId)),
			row(fileId, "general", false, url(fileId), mode(fileId)),
			row(noMainId, "general", true, url(noMainId), ""),
			row(configId, "config", true, "", ""),
			`{"repo":"id:` + secretId.String() + `","id":"` + secretId.String() + `","kind":"secret","write":false,"locked":true}`,
		}
		if len(out.Repos) != len(want) || strings.Contains(result.Text, unreadableId.String()) {
			t.Fatalf("evs_repos for %q: %s", name, result.Text)
		}
		for _, text := range want {
			if !rows[text] {
				t.Fatalf("evs_repos for %q lacks %s: %s", name, text, result.Text)
			}
		}
		wantKinds := map[Id]protocol.RepoKind{gitId: protocol.RepoKind_REPO_KIND_GENERAL, fileId: protocol.RepoKind_REPO_KIND_GENERAL,
			noMainId: protocol.RepoKind_REPO_KIND_GENERAL}
		if len(asked) == 0 || !maps.Equal(asked[len(asked)-1], wantKinds) {
			t.Fatalf("asked for %v", asked)
		}
		if name == "" {
			return
		}
		for _, repoId := range []Id{gitId, fileId, noMainId} {
			parsed, err := ParseGitRemoteUrl(url(repoId))
			if err != nil || parsed.Network != name || parsed.RepoId != repoId {
				t.Fatalf("git-remote-ur's parser: %+v, %v", parsed, err)
			}
			if resolved, err := EvsGitRemoteRepo(url(repoId)); err != nil || resolved != name+"/id:"+repoId.String() {
				t.Fatalf("the daemon's Git resolver: %q, %v", resolved, err)
			}
		}
	}
	// a network with no label: its canonical id (QD-1758)
	check(networkId.String())
	if err := table.SetNetwork(NetworkLabelRow{Root: testLabelRoot, NetworkId: networkId, Label: testDaemonLabelB}); err != nil {
		t.Fatal(err)
	}
	check(testDaemonLabelB)
	offline = true
	check("")
}
