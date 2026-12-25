//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Named are the clients that the store's own log alone lets in, and one that both let in and that only deposits into a
// repo that goes over: by its name, by its tags or by its id. Those that only deposit are named as such too.
func TestStorageMergeReconnectNames(t *testing.T) {
	source, ci, deploy := newTestConfigTagNet(t)
	destination := newTestConfigNetOf(t, "merge into")
	destination.withTagOwner(ci, destination.ownerMemberId)
	repoId, keptId := source.createRepo("moves"), source.createRepo("stays")
	admit := func(net *testConfigNet, label string, ephemeral bool, tagIds ...Id) testConfigDevice {
		t.Helper()
		device := net.device(label, net.ownerMemberId)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
			net.admission(device, tagIds, ephemeral, net.timeMs+60*60*1000, 0))
		return device
	}
	grant := func(device testConfigDevice, repoId Id, role protocol.RepoGrantRole) {
		t.Helper()
		source.mustPost(source.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: source.header(), RepoId: repoId.Bytes(), Subject: device.sidecarId.Bytes(), Role: role,
		})
	}
	const deposit, reader = protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER

	named, tagged := admit(source, "named server", false, ci), admit(source, "tagged agent", false, deploy, ci)
	phone := source.admitMemberDevice("a phone of the store")
	depositor, kept, reads := admit(source, "depositor", false, ci), admit(source, "deposits elsewhere", false, ci), admit(source, "reads", false, ci)
	grant(named, repoId, deposit)
	grant(depositor, repoId, deposit)
	grant(kept, keptId, deposit)
	grant(reads, repoId, deposit)
	grant(reads, repoId, reader)
	removedThere := admit(source, "removed by the network", false, ci)
	grant(removedThere, repoId, deposit)
	for _, label := range []string{"depositor", "deposits elsewhere", "reads", "removed by the network"} {
		admit(destination, label, false, ci)
	}
	destination.mustPost(destination.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		destination.revocation(removedThere, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	removed := admit(source, "removed by the store", false, ci)
	source.mustPost(source.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		source.revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	admit(source, "a runner", true, ci)

	files := map[string][]byte{
		ConfigHeadNamesPath: testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
			{SidecarId: named.sidecarId.Bytes(), Name: "build-server"},
		}}),
		ConfigHeadTagsPath: testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
			{Name: "ci", AtomId: ci.Bytes()}, {Name: "deploy", AtomId: deploy.Bytes()},
		}}),
	}
	head := testConfigHead(t, source)
	for path, content := range files {
		next, err := head.WithFile(path, content)
		if err != nil {
			t.Fatal(err)
		}
		head = next
	}
	require := func(step string, head *ConfigHead, repoIds []Id, depositing []string, others ...string) {
		t.Helper()
		slices.Sort(depositing)
		want := slices.Sorted(slices.Values(append(others, depositing...)))
		reconnect, err := StorageMergeReconnects(source.log.State(), head, destination.log.State(), repoIds, time.UnixMilli(source.timeMs))
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if !slices.Equal(reconnect.Names, want) || !slices.Equal(reconnect.DepositingNames, depositing) {
			t.Fatalf("%s: %+v, wanted %q, depositing %q", step, reconnect, want, depositing)
		}
	}
	idOf := func(device testConfigDevice) string { return device.sidecarId.String() }
	taggedName, depositorName := "tag:ci tag:deploy "+idOf(tagged)[:8], "tag:ci "+idOf(depositor)[:8]
	require("the repo goes over", head, []Id{repoId}, []string{"build-server", depositorName}, taggedName, idOf(phone))
	require("no repo goes over under its id", head, nil, []string{}, "build-server", taggedName, idOf(phone))
	require("no config is held", nil, []Id{repoId}, []string{idOf(named), idOf(depositor)}, idOf(tagged), idOf(phone))

	// one id under another key is another client
	other := destination.device("tagged agent", destination.ownerMemberId)
	other.key = testConfigDeviceKey("another key")
	destination.mustPost(destination.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		destination.admission(other, []Id{ci}, false, destination.timeMs+60*60*1000, 0))
	require("another client under the id", nil, nil, []string{}, idOf(named), idOf(tagged), idOf(phone))
}
