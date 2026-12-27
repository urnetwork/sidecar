//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A device makes its member's vault before anybody wrote, so an island with nothing but such a vault has nothing to
// move, and its device joins another store with no bar; one entry in it, another repo beside it or a vault that can't
// be read each make the move.
func TestStorageMoveCarriesNoVaultNothingWasWrittenTo(t *testing.T) {
	world := newEvsStreamsWorld(t, 1)
	vault := &sidecar.SidecarMigrationRepo{RepoId: world.repoId, Vault: true}
	if !sidecar.StorageMoveCarriesNothing(t.Context(), nil, world.reader) {
		t.Error("an island with no repo is moved")
	}
	if !sidecar.StorageMoveCarriesNothing(t.Context(), []*sidecar.SidecarMigrationRepo{vault}, world.reader) {
		t.Error("a vault nothing was written to is moved")
	}
	for name, repos := range map[string][]*sidecar.SidecarMigrationRepo{
		"another repo beside it": {vault, {RepoId: world.repoId}},
		"a vault evs can't read": {vault, {RepoId: sidecar.NewId(), Vault: true}},
	} {
		if sidecar.StorageMoveCarriesNothing(t.Context(), repos, world.reader) {
			t.Errorf("%s is left behind", name)
		}
	}
	if sidecar.StorageMoveCarriesNothing(t.Context(), []*sidecar.SidecarMigrationRepo{vault}, nil) {
		t.Error("a vault no client reads is left behind")
	}
	world.append(t, world.writers[0], 1, 1)
	if sidecar.StorageMoveCarriesNothing(t.Context(), []*sidecar.SidecarMigrationRepo{vault}, world.reader) {
		t.Error("a vault with an entry is left behind")
	}
}

// A repo that isn't a vault holds nothing either until something is saved in it; a store that doesn't answer for one may
// hold something.
func TestStorageHoldsNothingUntilSomethingIsSaved(t *testing.T) {
	world := newEvsStreamsWorld(t, 1)
	repos := []*sidecar.SidecarMigrationRepo{{RepoId: world.repoId}}
	if !sidecar.StorageMoveNothingWritten(t.Context(), nil, world.reader) || !sidecar.StorageMoveNothingWritten(t.Context(), repos, world.reader) {
		t.Error("a store that nobody saved anything in holds something")
	}
	if sidecar.StorageMoveNothingWritten(t.Context(), append(repos, &sidecar.SidecarMigrationRepo{RepoId: sidecar.NewId()}), world.reader) ||
		sidecar.StorageMoveNothingWritten(t.Context(), repos, nil) {
		t.Error("a store that doesn't answer holds nothing")
	}
	world.append(t, world.writers[0], 1, 1)
	if sidecar.StorageMoveNothingWritten(t.Context(), repos, world.reader) {
		t.Error("a store with an entry holds nothing")
	}
}
