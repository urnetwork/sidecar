//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// What a sign-out reads of the store a device left by a join that had nothing to bring, and of one that went to our servers
// and is still cleaned up (owner decisions 1187, 1593). Synthetic values only.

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

// Once a move to our servers has brought every folder over, the store on the device stays its store in use until it is
// cleaned up, for up to 7 days after a folder was deleted. The storage is nobody's only copy by then, and no longer what the
// others use, so a sign-out says neither: it says that the move isn't finished, until the log names the device no more. Then it
// asks nothing. A folder that stays for its member's own device to bring is still used here, and so is a folder on its way.
func TestASignOutWaitsForTheCleaningAfterAMoveToOurServers(t *testing.T) {
	for _, others := range []bool{false, true} {
		ctx := t.Context()
		net := newStorageJoinTestNet(t, "network that moved up", "the device that had the storage")
		notesId, photosId, thisId := net.createGeneralRepo("notes"), net.createGeneralRepo("photos"), net.owner.sidecarId
		inUse := SidecarLogoutStorageOwn
		if others {
			net.admitDevice(net.owner, net.device("phone", net.ownerMemberId), 0)
			inUse = SidecarLogoutStorageShared
		}
		sidecar := newStorageJoinTestDeviceWith(t, net.networkId, net.owner, nil).sidecar
		setTestStorageMode(t, sidecar, StorageModeNetwork, thisId)
		component := newTestStorageComponent(t, sidecar, false)
		sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
		component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: sidecar.log})
		service := component.Service()
		if service == nil {
			t.Fatal("the store did not open")
		}
		written := map[string][]byte{ConfigEntryKey(net.networkId, 0): net.signedGenesis}
		for digest, rows := range net.source.rows {
			written[ConfigRowsKey(net.networkId, digest[:])] = rows
		}
		for i, entry := range net.entries {
			written[ConfigEntryKey(net.networkId, uint64(i)+1)] = entry
		}
		for key, body := range written {
			if err := service.ConfigSequencer().putImmutable(ctx, net.networkId, key, body); err != nil {
				t.Fatal(err)
			}
		}
		genesis := storageJoinTestGenesis(net)
		migration := &SidecarMigration{
			MigrationId: NewId(), Whole: true, Reason: SidecarMigrationUpgrade, State: SidecarMigrationRunning, Stage: StorageMoveStageFiles,
			Source:      StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: genesis},
			Destination: &StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis},
			Upgrade:     &SidecarMigrationToHosted{LogMoveId: NewId()},
			Repos:       []*SidecarMigrationRepo{{RepoId: notesId, Step: SidecarMigrationStepFreed}, {RepoId: photosId, Step: SidecarMigrationStepCopied}},
		}
		for _, step := range []struct {
			when   string
			change func()
			want   SidecarLogoutStorageState
		}{
			{when: "while a folder is on its way", change: func() {}, want: inUse},
			{when: "while a folder stays for its member's device", change: func() {
				staysId := NewId()
				migration.Stage, migration.Repos[1].Stays = StorageMoveStageCleaning, &staysId
			}, want: inUse},
			{when: "while the store is cleaned up", change: func() {
				migration.Repos[1].Stays, migration.Repos[1].Step = nil, SidecarMigrationStepFreed
			}, want: SidecarLogoutStorageUnknown},
			{when: "once the log names the device no more", change: func() {
				migration.Upgrade.LeftStore = service.Directory()
			}, want: SidecarLogoutStorageNone},
		} {
			step.change()
			if err := sidecar.StorageMigrations().save(migration); err != nil {
				t.Fatal(err)
			}
			held, err := component.logoutStorage(ctx, net.networkId)
			if err != nil {
				t.Fatal(err)
			}
			if held.State != step.want || held.Moving != (step.want == SidecarLogoutStorageUnknown) {
				t.Errorf("%s, with others %t, a sign-out reads %+v", step.when, others, held)
			}
		}
	}
}
