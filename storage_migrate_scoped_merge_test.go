//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A cross-log source run cannot open clients before the host supplies a fence and a grant writer.
func TestStorageMigrationScopedMergeRequiresSourceAuthority(t *testing.T) {
	var running *Sidecar
	open := running.ScopedStorageMigrationAccess(StorageMigrationMergeAuthority{})
	holder := evsTestId("migration source holder")
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder, GenesisSha256: evsTestBytes("source Genesis", 32)}
	destination := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: evsTestBytes("destination Genesis", 32)}
	access, err := open(t.Context(), source, destination, true)
	if access != nil || !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a missing source fence or grant writer: %v, %v", access, err)
	}
	destination.GenesisSha256 = source.GenesisSha256
	access, err = open(t.Context(), source, destination, false)
	if access != nil || !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a same-Genesis request on the cross-log route: %v, %v", access, err)
	}
}

// The merge of this device's own store files its repos and judges their readers itself, so it opens without the two parts
// that any other merge needs for that; the fence and the grant writer both need.
func TestStorageMigrationMergeAuthorityOfTheDevicesOwnStore(t *testing.T) {
	freeze := func(ctx context.Context, source StorageStoreRef, migrationId Id, repoId Id) (func(), error) {
		return func() {}, nil
	}
	act := func(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id) error {
		return nil
	}
	check := func(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id, targetId Id) error {
		return nil
	}
	opened := func(source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients) {}
	for _, c := range []struct {
		name      string
		authority StorageMigrationMergeAuthority
		want      bool
	}{
		{name: "all of it", authority: StorageMigrationMergeAuthority{FreezeSource: freeze, CreateRepo: act, CheckReaders: check, RefileGrants: act}, want: true},
		{name: "no repo writer", authority: StorageMigrationMergeAuthority{FreezeSource: freeze, CheckReaders: check, RefileGrants: act}},
		{name: "no judge of readers", authority: StorageMigrationMergeAuthority{FreezeSource: freeze, CreateRepo: act, RefileGrants: act}},
		{name: "the device's own store", authority: StorageMigrationMergeAuthority{FreezeSource: freeze, RefileGrants: act, opened: opened}, want: true},
		{name: "the device's own store with no fence", authority: StorageMigrationMergeAuthority{RefileGrants: act, opened: opened}},
		{name: "the device's own store with no grant writer", authority: StorageMigrationMergeAuthority{FreezeSource: freeze, opened: opened}},
	} {
		if got := c.authority.whole(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// The keys api of this device's own clients, which takes the groups of moved repos.
type testMovedRepoKeys struct {
	GkmClient
	adoptErr error
	repoIds  []Id
}

// Keeps the repo it was asked for.
func (self *testMovedRepoKeys) AdoptReform(ctx context.Context, repoId Id) (bool, error) {
	self.repoIds = append(self.repoIds, repoId)
	return self.adoptErr == nil, self.adoptErr
}

// The device that merged takes a moved repo's keys with its own clients once they use the store it went to, whether
// gkm answers or not, and asks nothing of them while they are at another store or at none yet.
func TestStorageMigrationDeviceTakesAMovedReposKeys(t *testing.T) {
	keys := &testMovedRepoKeys{}
	core := &Sidecar{settings: DefaultSidecarSettings(), log: NewNoopLogger()}
	core.leg = &sidecarConnectLeg{sidecar: core, components: []SidecarComponent{&EvsComponent{client: &EvsClient{args: &EvsClientArgs{Gkm: keys}}}}}
	holderId, otherId, repoId := evsTestId("holder"), evsTestId("another holder"), evsTestId("moved repo")
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId}
	tracker := core.storeTracker()
	for _, c := range []struct {
		name        string
		inUse       StorageStoreRef
		initialized bool
		destination StorageStoreRef
		adoptErr    error
		want        []Id
	}{
		{name: "the store in use", inUse: island, initialized: true, destination: island, want: []Id{repoId}},
		{name: "a gkm that is away", inUse: island, initialized: true, destination: island, adoptErr: errors.New("away"), want: []Id{repoId}},
		{name: "the hosted store by either name", inUse: StorageStoreRef{}, initialized: true, destination: StorageStoreRef{Mode: StorageModeHosted}, want: []Id{repoId}},
		{name: "another holder's store", inUse: island, initialized: true, destination: StorageStoreRef{Mode: StorageModeIsland, HolderId: &otherId}},
		{name: "another mode", inUse: island, initialized: true, destination: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId}},
		{name: "no store in use yet", inUse: island, destination: island},
	} {
		keys.repoIds, keys.adoptErr = nil, c.adoptErr
		tracker.inUse, tracker.initialized = c.inUse, c.initialized
		core.takeMovedRepo(t.Context(), c.destination, repoId)
		if !slices.Equal(keys.repoIds, c.want) {
			t.Errorf("%s: asked for %v, not %v", c.name, keys.repoIds, c.want)
		}
	}
}
