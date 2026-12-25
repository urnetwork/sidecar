//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"errors"
	"net/http"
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
	without := &storageMoveWithout{sidecar: moves.sidecar}
	if err := without.goOnWithout(t.Context(), NewId(), nil); !errors.Is(err, ErrStorageMoveAway) {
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
		opener := &storageGivenOpener{ownId: phoneId, now: now, key: func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
			return nil, c.err
		}}
		keyless, err := opener.keyless(t.Context(), state, world.laptop.sidecarId, nil)
		if err != nil || !slices.Equal(keyless, c.want) {
			t.Errorf("%s: %v, %v", c.name, keyless, err)
		}
	}
	away := errors.New("no answer")
	opener := &storageGivenOpener{ownId: phoneId, now: now, key: func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
		return nil, away
	}}
	if _, err := opener.keyless(t.Context(), state, world.laptop.sidecarId, nil); !errors.Is(err, away) {
		t.Errorf("without an answer: %v", err)
	}
	left := &StorageMoveLeftError{KeylessIds: []Id{brought}}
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

// Another Owner's device opens each whole copy of the lost one's, as its admin, and goes on past what it can't keep: a copy
// that isn't whole, one whose keys nobody has, and a mailbox that is another Owner's own. An answer that doesn't come ends it.
func TestStorageWithoutOpensEachWholeCopy(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted, phoneId, laptopId := world.hosted, world.hosted.owner.sidecarId, world.laptop.sidecarId
	whole, broken, keyless := testConfigId("whole"), testConfigId("not whole"), testConfigId("keyless")
	mailbox, own := testConfigId("a mailbox"), testConfigId("the phone's own")
	create := func(signer testConfigDevice, repoId Id, kind protocol.RepoKind) {
		hosted.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: hosted.header(), RepoId: repoId.Bytes(), Kind: kind})
	}
	for _, repoId := range []Id{whole, broken, keyless} {
		create(world.laptop, repoId, protocol.RepoKind_REPO_KIND_GENERAL)
	}
	create(world.laptop, mailbox, protocol.RepoKind_REPO_KIND_MAILBOX)
	create(hosted.owner, own, protocol.RepoKind_REPO_KIND_GENERAL)
	world.file(world.laptop, world.laptop)
	entry, _ := hosted.log.State().HostedStoreMerge(laptopId)

	var opened []Id
	var away error
	opener := &storageGivenOpener{
		// the mailbox's owner is somebody else than whoever goes on
		ownId: phoneId, memberId: testConfigId("another Owner"), now: time.UnixMilli(hosted.log.State().timeMs),
		open: func(ctx context.Context, repoId Id, moveId Id) error {
			repo := func() *protocol.AclRepo {
				acl, err := hosted.log.State().Acl()
				if err != nil {
					t.Fatal(err)
				}
				return acl.Repo(repoId)
			}()
			if moveId != world.moveId || !storageRepoAdminIs(repo, phoneId) {
				t.Errorf("%s was opened for %s without the right to it", repoId, moveId)
			}
			opened = append(opened, repoId)
			if repoId == broken {
				return &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE}
			}
			return away
		},
		admit: func(ctx context.Context, repo *protocol.AclRepo) (*ConfigState, error) {
			hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
				Header: hosted.header(), RepoId: repo.GetRepoId(), SidecarId: phoneId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
			})
			return hosted.log.State(), nil
		},
		key: func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
			switch repoId {
			case keyless:
				return nil, ErrGkmKeyMissing
			case broken, mailbox:
				t.Errorf("the key of %s was asked for, which is closed", repoId)
			}
			return &EvsRepoKey{}, nil
		},
	}
	missing := []Id{whole, broken, keyless, mailbox, own}
	state, left, err := opener.openAll(t.Context(), hosted.log.State(), entry, missing)
	if err != nil || !slices.Equal(opened, []Id{whole, broken, keyless}) || !slices.Equal(left.RepoIds, []Id{broken, mailbox}) || !slices.Equal(left.KeylessIds, []Id{keyless}) {
		t.Fatalf("opened %v, left %+v, %v", opened, left, err)
	}
	away = &EvsError{Status: http.StatusServiceUnavailable, Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}
	if _, _, err := opener.openAll(t.Context(), state, entry, missing); !errors.Is(err, ErrStorageMoveAway) {
		t.Fatalf("without an answer: %v", err)
	}
}

// A second yes goes on only where it names all that can't be kept. It's kept for a cut, and what a yes from before the
// merge entry was about counts for nothing.
func TestStorageWithoutGoesOnByASecondYesThatNamesTheRest(t *testing.T) {
	broken, keyless, later := testConfigId("not whole"), testConfigId("keyless"), testConfigId("later")
	record := &storageWithoutRecord{RepoIds: []Id{broken, keyless}}
	left := &StorageMoveLeftError{RepoIds: []Id{broken}, KeylessIds: []Id{keyless}}
	for _, c := range []struct {
		name  string
		left  *StorageMoveLeftError
		leave []Id
		want  bool
	}{
		{name: "the first yes", left: left},
		{name: "a yes that names one", left: left, leave: []Id{keyless}},
		{name: "a yes that names both", left: left, leave: []Id{keyless, broken, NewId()}, want: true},
		{name: "a cut", left: left, want: true},
		{name: "one that broke since", left: &StorageMoveLeftError{RepoIds: []Id{broken, later}}},
		{name: "nothing left", left: &StorageMoveLeftError{}, want: true},
	} {
		// only a yes that goes on is written down
		tried := &storageWithoutRecord{RepoIds: slices.Clone(record.RepoIds), Named: record.Named}
		if got := tried.takesIn(c.left, c.leave); got != c.want {
			t.Fatalf("%s: goes on %t", c.name, got)
		} else if got {
			record = tried
		}
	}
	if !slices.Equal(record.RepoIds, []Id{broken, keyless}) {
		t.Fatalf("given up: %v", record.RepoIds)
	}
}

// A repo without a key here is given up only where the lost device alone can have it: another of the person's devices that is
// an admin of it, as each is of their vault once it has the keys, may only be off.
func TestStorageWithoutKeepsWhatAnotherDeviceMayRead(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted, phoneId, laptopId := world.hosted, world.hosted.owner.sidecarId, world.laptop.sidecarId
	desktop := hosted.device("desktop", hosted.ownerMemberId)
	hosted.admitDevice(hosted.owner, desktop, 0)
	vault, alone := testConfigId("the vault"), testConfigId("on the laptop alone")
	for repoId, kind := range map[Id]protocol.RepoKind{vault: protocol.RepoKind_REPO_KIND_VAULT, alone: protocol.RepoKind_REPO_KIND_GENERAL} {
		hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: hosted.header(), RepoId: repoId.Bytes(), Kind: kind})
	}
	hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: hosted.header(), RepoId: vault.Bytes(), SidecarId: desktop.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	keyless := func() []Id {
		state := hosted.log.State()
		opener := &storageGivenOpener{ownId: phoneId, now: time.UnixMilli(state.timeMs), key: func(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
			return nil, ErrGkmKeyMissing
		}}
		repoIds, err := opener.keyless(t.Context(), state, laptopId, nil)
		if err != nil {
			t.Fatal(err)
		}
		return repoIds
	}
	if repoIds := keyless(); !slices.Equal(repoIds, []Id{alone}) {
		t.Fatalf("with the desktop: %v", repoIds)
	}
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: hosted.header(), SidecarId: desktop.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	if repoIds := keyless(); len(repoIds) != 2 || !slices.Contains(repoIds, vault) {
		t.Fatalf("without the desktop: %v", repoIds)
	}
}

// Until a yes names what a device that gave its store over leaves behind, each call asks again whether it's lost: the person
// is told to turn it on instead. A yes that was carried on from isn't asked about again, nor one from before the entry's end.
func TestStorageWithoutAsksAgainWhetherTheDeviceIsLost(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted, laptopId, moveId := world.hosted, world.laptop.sidecarId, NewId()
	var none *storageWithoutRecord
	first := &storageWithoutRecord{MigrationId: moveId, SidecarId: laptopId}
	named := &storageWithoutRecord{MigrationId: moveId, SidecarId: laptopId, Named: true}
	check := func(at string, wantFirst bool) {
		t.Helper()
		state := hosted.log.State()
		if none.goesOn(state, moveId) || named.goesOn(state, NewId()) {
			t.Errorf("%s: goes on without a record of the move", at)
		}
		if first.goesOn(state, moveId) != wantFirst || !named.goesOn(state, moveId) {
			t.Errorf("%s: the first yes goes on %t, the second %t", at, !wantFirst, named.goesOn(state, moveId))
		}
	}
	check("before the entry", true)
	world.file(world.laptop, world.laptop)
	check("after the entry", false)
	world.retire()
	check("after its end", true)
}

// The device that the storage still comes from isn't removed in the ordinary way. As lost or stolen it is, before its merge
// entry and after, and another one can still go on without it then: its entry and its rows stand, and its turn can be ended.
func TestAStolenDeviceIsRemovedWhileItsStorageMoves(t *testing.T) {
	for _, given := range []bool{false, true} {
		world := newStorageMergeHomeWorld(t)
		hosted, laptopId := world.hosted, world.laptop.sidecarId
		if given {
			world.file(world.laptop, world.laptop)
		}
		var refusal *DeviceRevokeError
		if err := checkDeviceRevokeMoving(hosted.log.State(), laptopId, DeviceRevokeLost); !errors.As(err, &refusal) || refusal.Code != DeviceRevokeCodeMoving {
			t.Fatalf("given over %t: an ordinary removal: %v", given, err)
		}
		if err := errors.Join(checkDeviceRevokeMoving(hosted.log.State(), laptopId, DeviceRevokeCompromise),
			checkDeviceRevokeMoving(hosted.log.State(), hosted.owner.sidecarId, DeviceRevokeLost)); err != nil {
			t.Fatalf("given over %t: %v", given, err)
		}
		hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			Header: hosted.header(), SidecarId: laptopId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, SinceN: hosted.n,
		})
		state := hosted.log.State()
		if _, stands := state.HostedStoreMerge(laptopId); stands != given || !hostedStorageComesFrom(state, laptopId) || state.SidecarRow(laptopId).GetRevokedAt() == 0 {
			t.Fatalf("given over %t: after the removal its entry stands %t", given, stands)
		}
		end := hostedDesignationEnd(state, laptopId)
		end.Header = hosted.header()
		hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, end)
		if hostedStorageComesFrom(hosted.log.State(), laptopId) {
			t.Fatalf("given over %t: its turn isn't over", given)
		}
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
