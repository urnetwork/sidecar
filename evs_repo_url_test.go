//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The same repo kind can hold either signed mode. A new repo still has a URL before any read of main.
func TestEvsRepoRemotesUseSignedMain(t *testing.T) {
	for _, test := range []struct {
		mode protocol.EvsRefMode
		want string
	}{
		{protocol.EvsRefMode_EVS_REF_GIT, "git"},
		{protocol.EvsRefMode_EVS_REF_FILE, "file"},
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
		reader.client.forgetRefHead(world.repoId, world.refId, 1)
		if lost := hosted.EvsRepoRemotes(reader.client, kinds); lost[world.repoId] != before[world.repoId] {
			t.Fatalf("a lost head supplied a mode: %v", lost)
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
