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
