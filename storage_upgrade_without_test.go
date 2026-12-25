//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// What was on a lost device alone and is this person's to delete: never another person's own repos, nor what a network has
// only once.
func TestStorageWithoutDeletesOnlyWhatIsThePersons(t *testing.T) {
	memberId, otherId := NewId(), NewId()
	for _, c := range []struct {
		name  string
		kind  protocol.RepoKind
		owner *Id
		goes  bool
	}{
		{name: "a repo of the network's", kind: protocol.RepoKind_REPO_KIND_GENERAL, goes: true},
		{name: "the network's mail settings", kind: protocol.RepoKind_REPO_KIND_MAILCFG, goes: true},
		{name: "the person's vault", kind: protocol.RepoKind_REPO_KIND_VAULT, owner: &memberId, goes: true},
		{name: "the person's mailbox", kind: protocol.RepoKind_REPO_KIND_MAILBOX, owner: &memberId, goes: true},
		{name: "another person's vault", kind: protocol.RepoKind_REPO_KIND_VAULT, owner: &otherId},
		{name: "another person's mailbox", kind: protocol.RepoKind_REPO_KIND_MAILBOX, owner: &otherId},
		{name: "the settings", kind: protocol.RepoKind_REPO_KIND_CONFIG},
		{name: "the directory", kind: protocol.RepoKind_REPO_KIND_DIRECTORY},
		{name: "the listeners", kind: protocol.RepoKind_REPO_KIND_LISTENERS},
	} {
		repo := &protocol.AclRepo{Kind: c.kind}
		if c.owner != nil {
			repo.OwnerMemberId = c.owner.Bytes()
		}
		if storageLostRepoGoes(repo, memberId) != c.goes {
			t.Errorf("%s: wanted %t", c.name, c.goes)
		}
	}
}

// A device that can't read the network's log now goes on without nobody, and records nothing.
func TestStorageWithoutWaitsForTheLog(t *testing.T) {
	moves, _, _ := newTestStorageMoves(t, t.Context())
	mover := &storageTeamMover{sidecar: moves.sidecar}
	if err := mover.GoOnWithout(t.Context(), NewId()); !errors.Is(err, ErrStorageMoveAway) {
		t.Fatal(err)
	}
	store, _, err := moves.sidecar.storageStateStore()
	if err != nil {
		t.Fatal(err)
	}
	if record, err := evsCacheReadJson[storageWithoutRecord](store, storageWithoutFileName); err != nil || record != nil {
		t.Fatalf("recorded %+v, %v", record, err)
	}
}

// Nobody goes on without a device that gave its store over: what arrived of it is the only copy that opens again.
func TestStorageWithoutLeavesAStoreThatWasGivenOver(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	if err := storageWithoutGiven(world.hosted.log.State(), world.laptop.sidecarId); err != nil {
		t.Fatalf("before the entry: %v", err)
	}
	world.file(world.laptop, world.laptop)
	if err := storageWithoutGiven(world.hosted.log.State(), world.laptop.sidecarId); !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("after the entry: %v", err)
	}
}
