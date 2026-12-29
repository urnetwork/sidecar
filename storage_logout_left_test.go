//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// What a sign-out reads of the store a device left by a join that had nothing to bring (owner decisions 1187, 1593).
// Synthetic values only.

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An app makes the person's vault by itself, on the device's own storage too. A device that then joins the network's storage
// brings nothing, so no move is recorded, and what it left holds only that vault and the list of what the device serves. A
// sign-out asks nothing about it. It asks as before while that storage is the one in use, and once anything was saved there.
func TestASignOutAsksNothingAboutAStoreThatHeldNothingToBring(t *testing.T) {
	ctx := t.Context()
	net := newStorageJoinTestNet(t, "network of the join", "the device that joined")
	net.nextBaseFeatures(AuthFeatureListeners)
	if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("the base that turns lists of listeners on: %v", verdict.Refusal)
	}
	vaultId := NewId()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_LISTENERS,
	})
	thisId, holderId := net.owner.sidecarId, NewId()
	// no limits are read, so the mode is the recorded one
	sidecar := newStorageJoinTestDeviceWith(t, net.networkId, net.owner, nil).sidecar
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: sidecar.log})
	island := component.Service()
	if island == nil {
		t.Fatal("the island did not open")
	}
	written := map[string][]byte{ConfigEntryKey(net.networkId, 0): net.signedGenesis}
	for digest, rows := range net.source.rows {
		written[ConfigRowsKey(net.networkId, digest[:])] = rows
	}
	for i, entry := range net.entries {
		written[ConfigEntryKey(net.networkId, uint64(i)+1)] = entry
	}
	for key, body := range written {
		if err := island.ConfigSequencer().putImmutable(ctx, net.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	reads := func(when string, want SidecarLogoutStorage) {
		t.Helper()
		held, err := component.logoutStorage(ctx, net.networkId)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if held.State != want.State || held.VaultCount != want.VaultCount {
			t.Errorf("%s a sign-out reads %+v", when, held)
		}
	}
	reads("while it is in use", SidecarLogoutStorage{State: SidecarLogoutStorageOwn, VaultCount: 1})

	setTestStorageMode(t, sidecar, StorageModeNetwork, holderId)
	component.reconcile()
	if component.Service() != nil {
		t.Fatal("the island is still the store in use")
	}
	reads("after the join", SidecarLogoutStorage{State: SidecarLogoutStorageNone})

	// the island again, for a login that is saved there and stays
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
	component.reconcile()
	island = component.Service()
	if island == nil {
		t.Fatal("the island did not open again")
	}
	cluster, err := island.Backend().BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(ctx, storageExportHeadKeyPrefix+EvsKeyId(vaultId)+"/"+EvsKeyId(NewId()), []byte("a login's head"), nil); err != nil {
		t.Fatal(err)
	}
	setTestStorageMode(t, sidecar, StorageModeNetwork, holderId)
	component.reconcile()
	reads("with a login that is only here", SidecarLogoutStorage{State: SidecarLogoutStorageOwn, VaultCount: 1})
}
