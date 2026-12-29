//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// What a device kept of its own is read where it is, before its move and once its person skipped it
// (storage_kept_read.go). Synthetic values only.

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// A phone that joined another device's store reads what it kept on its island, there: while the move waits for its
// person's yes and once the person skipped it. A repo of no move, one that has left and one of another device's store
// are kept nowhere here. While a move has the source for itself the read ends in words for a person, and a move that
// begins during a read goes on once that is over.
func TestAPhoneReadsWhatItKeptWhereItIs(t *testing.T) {
	_, phone, _, _ := newAdmittedImportTestPhone(t)
	net, world := newStoreOverEvsTestNet(t, "restored network", "new phone")
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &phone.device.sidecarId, GenesisSha256: storageJoinTestGenesis(net)}
	inUse := StorageStoreRef{Mode: StorageModeNetwork, HolderId: phone.storeHolderId, GenesisSha256: evsTestBytes("the store in use", 32)}
	phone.reachOverEvs(island, net, world)
	phone.ownWorldKey(world)
	ctx, engine := t.Context(), phone.sidecar.StorageMigrations()

	// what an app's read does, over the repo it is handed
	read := func(repo *EvsRepo) error {
		content := &bytes.Buffer{}
		if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: ConfigHeadGenesisPath}, content); err != nil {
			return err
		}
		if !bytes.Equal(content.Bytes(), net.signedGenesis) {
			t.Errorf("the kept file reads as %d other bytes", content.Len())
		}
		return nil
	}
	kept := func(step string, want error) {
		t.Helper()
		if err := phone.sidecar.ReadKeptRepo(ctx, world.repoId, read); !errors.Is(err, want) {
			t.Errorf("%s: the read of what the phone kept ends with %v, not %v", step, err, want)
		}
	}
	propose := func(source StorageStoreRef) *SidecarMigration {
		t.Helper()
		migration, err := engine.Propose(ctx, &StorageMigrationProposal{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: source, Destinations: []StorageStoreRef{inUse},
			Repos: []*SidecarMigrationRepo{{RepoId: world.repoId, Admin: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return migration
	}
	step := func(migration *SidecarMigration, state SidecarMigrationState, step SidecarMigrationStep) {
		t.Helper()
		migration.State, migration.Repos[0].Step = state, step
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
	}

	kept("with no move", ErrStorageRepoNotKept)
	elsewhere := island.clone()
	otherId := NewId()
	elsewhere.HolderId = &otherId
	other := propose(elsewhere)
	kept("with another device's move alone", ErrStorageRepoNotKept)
	step(other, SidecarMigrationDone, SidecarMigrationStepFreed)

	migration := propose(island)
	kept("before its move", nil)
	step(migration, SidecarMigrationDone, SidecarMigrationStepSkipped)
	kept("left there by its person", nil)

	// a move has the source for itself
	clients, err := phone.sidecar.OpenStorageMigrationStore(ctx, island)
	if err != nil {
		t.Fatal(err)
	}
	kept("while its move runs", ErrStorageMigrationRunning)
	clients.Close()

	// a move that begins during a read opens the source once the read is over
	opened := make(chan error, 1)
	if err := phone.sidecar.ReadKeptRepo(ctx, world.repoId, func(repo *EvsRepo) error {
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := phone.sidecar.OpenStorageMigrationStore(ended, island); err == nil || errors.Is(err, ErrStorageMigrationRunning) {
			t.Errorf("a move that begins during a read is told: %v", err)
		}
		go func() {
			clients, err := phone.sidecar.OpenStorageMigrationStore(ctx, island)
			if err == nil {
				clients.Close()
			}
			opened <- err
		}()
		return read(repo)
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-opened; err != nil {
		t.Errorf("a move that began during a read: %v", err)
	}

	step(migration, SidecarMigrationDone, SidecarMigrationStepFreed)
	kept("once it has moved", ErrStorageRepoNotKept)
}
