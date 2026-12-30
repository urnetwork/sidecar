//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"path"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The member's secret repos as an enclave's keeper reads them, each with one record, and the repos whose record was read.
type testEnclaveKeeperStore struct {
	repoIds       []Id
	repoIdRecords map[Id]testEnclaveKeeperRecord
	readIds       []Id
}

type testEnclaveKeeperRecord struct {
	name    string
	content []byte
}

func (self *testEnclaveKeeperStore) secretRepos(memberId Id) ([]Id, error) {
	return self.repoIds, nil
}

func (self *testEnclaveKeeperStore) readFile(ctx context.Context, repoId Id, name string, maxByteCount int) (*deviceSealFile, error) {
	record := self.repoIdRecords[repoId]
	if name != record.name {
		return nil, nil
	}
	self.readIds = append(self.readIds, repoId)
	return &deviceSealFile{Content: record.content, Version: 1}, nil
}

func (self *testEnclaveKeeperStore) listFiles(ctx context.Context, repoId Id, directory string) ([]string, error) {
	return nil, nil
}

func (self *testEnclaveKeeperStore) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	return errors.New("this keeper has nothing to write")
}

// The daemon of the person's agents' enclave holds what their devices seal to it: it answers their connections' states, and
// its keeper goes through every record. A plan's login stays on the device that signed in (DESIGN-COMPUTE §30.6), so one
// that an older release left in a repo is passed over, and neither keeps the keeper from the rest nor fails its pass.
func TestEnclaveDaemonHoldsTheMembersConnections(t *testing.T) {
	world := newTestEnclaveSponsorWorld(t)
	core, net := world.core, world.net
	store, err := newSidecarConnectionStore(core)
	if err != nil {
		t.Fatal(err)
	}
	components := newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return &fetchEnclaveComponent{installed: &testFetchEnclaveEgress{}}, nil
		}, nil),
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) { return store, nil }, nil),
	})
	core.compute.Store(components)
	t.Cleanup(components.close)
	if statuses, err := core.ConnectionStatuses(t.Context()); err != nil || statuses == nil || len(statuses) != 0 {
		t.Errorf("the enclave reads its member's connections as %v, %v", statuses, err)
	}

	connections, _, _, desktop := newTestConnectionWorld(t)
	saved, err := desktop.store.Save(t.Context(), testConnectionGoogleSave(t, "personal", []byte("synthetic-refresh")))
	if err != nil {
		t.Fatal(err)
	}
	// a plan's login stays on the device that signed in, so what stands beside a connection is a provider's key, and at
	// most a login that an older release left in a repo
	_, _, _, planDesktop := newTestPlanWorld(t)
	plan, err := planDesktop.plans.Save(t.Context(), testPlanChatGptSave("synthetic-plan-refresh", "synthetic-plan-access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	planLogins := planDesktop.plans.connections
	planFile, err := planLogins.repos.readFile(t.Context(), plan.RepoId, connectionFileName, planLogins.settings.Seal.RecordMaxByteCount)
	if err != nil || planFile == nil {
		t.Fatalf("the plan's login on its own device: %v", err)
	}
	keys, _, keyDesktop, _ := newTestProviderKeyWorld(t, nil)
	key := keyDesktop.save(t, testProviderKeySave(testProviderKeyCanary))
	keeperStore := &testEnclaveKeeperStore{repoIdRecords: map[Id]testEnclaveKeeperRecord{}}
	for _, record := range []testEnclaveKeeperRecord{
		{name: connectionFileName, content: planFile.Content},
		{name: providerKeyFileName, content: keys.file(key.RepoId, providerKeyFileName)},
		{name: connectionFileName, content: connections.file(saved.RepoId, connectionFileName)},
	} {
		repoId := NewId()
		net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
		keeperStore.repoIds, keeperStore.repoIdRecords[repoId] = append(keeperStore.repoIds, repoId), record
	}
	core.ConfigFollower().Client().configLog.Store(net.log)
	sealer, err := newSidecarDeviceSealer(core)
	if err != nil {
		t.Fatal(err)
	}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: sealer, Store: keeperStore, Kinds: []*DeviceSealRecordKind{testConnectionKind(t), testProviderKeyKind(t)}, Clock: core.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	// the enclave runs with a provider whose copy of a login the person has to allow, and they have not
	running := world.file.Incarnations[0]
	running.Step, running.SidecarId, world.file.Provider = EnclaveStepRunning, &world.incarnation.sidecarId, "cathedral"
	data, err := MarshalEnclaveSettingsFile(world.file, core.settings.Enclave)
	if err != nil {
		t.Fatal(err)
	}
	settingsPath := EnclaveSettingsPath(world.file.EnclaveId)
	world.vault.push(
		&evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}},
		&evsTestChange{path: settingsPath, content: data, segment: true},
	)
	if err := keeper.Sync(t.Context()); err != nil {
		t.Errorf("the pass beside a login that the enclave may not hold: %v", err)
	}
	if !slices.Equal(keeperStore.readIds, keeperStore.repoIds) {
		t.Errorf("the keeper read the records of %v, want %v", keeperStore.readIds, keeperStore.repoIds)
	}
}
