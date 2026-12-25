//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// Before another Owner's device goes on without one that gave its store over, it knows which of what that one brought nobody
// here can read. The designation then ends by the entry, which the log asks for.
func TestStorageWithoutADeviceThatGaveItsStoreOver(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted, now := world.hosted, time.UnixMilli(world.hosted.log.State().timeMs)
	brought, own, deleted := testConfigId("brought"), testConfigId("the phone's"), testConfigId("brought and deleted")
	for repoId, signer := range map[Id]testConfigDevice{brought: world.laptop, deleted: world.laptop, own: hosted.owner} {
		hosted.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: hosted.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
	}
	hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: hosted.header(), RepoId: brought.Bytes(), SidecarId: hosted.owner.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: hosted.header(), RepoId: deleted.Bytes(), DeletionId: testConfigId("a deletion").Bytes(),
	})
	world.file(world.laptop, world.laptop)
	state, phoneId := hosted.log.State(), hosted.owner.sidecarId
	for _, c := range []struct {
		name string
		err  error
		want []Id
	}{
		{name: "its keys came"},
		{name: "nobody handed its keys on", err: errors.Join(ErrGkmUnavailable, ErrGkmKeyMissing), want: []Id{brought}},
	} {
		keyless, err := storageMergeKeyless(t.Context(), state, func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
			return nil, c.err
		}, world.laptop.sidecarId, phoneId, now)
		if err != nil || !slices.Equal(keyless, c.want) {
			t.Errorf("%s: %v, %v", c.name, keyless, err)
		}
	}
	away := errors.New("no answer")
	if _, err := storageMergeKeyless(t.Context(), state, func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
		return nil, away
	}, world.laptop.sidecarId, phoneId, now); !errors.Is(err, away) {
		t.Errorf("without an answer: %v", err)
	}
	left := &StorageMoveLeftError{RepoIds: []Id{brought}, Keyless: true}
	if refusal := StorageActRefusal(left); refusal == nil || !strings.Contains(refusal.Message, brought.String()) {
		t.Errorf("the person is told %+v", refusal)
	}

	if !state.OwnersOwnDevice(world.laptop.sidecarId, now) || state.OwnersOwnDevice(testConfigId("nobody's"), now) {
		t.Error("the Owner's devices are others")
	}
	end := hostedDesignationEnd(state, world.laptop.sidecarId)
	end.Header = hosted.header()
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, end)
	if hostedStorageComesFrom(hosted.log.State(), world.laptop.sidecarId) {
		t.Error("the designation stands")
	}
}

// What the hosted store says of a copy that isn't whole is final; a right or an entry that it doesn't know yet isn't.
func TestStorageWithoutAsksAgainForWhatIsNew(t *testing.T) {
	for code, want := range map[protocol.EvsRefusalCode]bool{
		protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE: true, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY: true,
		protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED: true, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND: true,
		protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING: false, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE: false,
		protocol.EvsRefusalCode_EVS_REFUSAL_BUSY: false, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE: false,
	} {
		status, _ := EvsRefusalStatus(code)
		if storageMergeNotWhole(&EvsError{Status: status, Code: code}) != want {
			t.Errorf("%s: wanted %t", code, want)
		}
	}
}
