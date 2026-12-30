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

// An opener that has no repo's key for err, in front of a gkm that doesn't say who has them and servers that don't say when
// they heard from anybody.
func newTestGivenOpener(ownId Id, now time.Time, err error) *storageGivenOpener {
	return &storageGivenOpener{
		ownId: ownId, now: now,
		key:     func(ctx context.Context, repoId Id) (*EvsRepoKey, error) { return nil, err },
		held:    func(ctx context.Context, repoId Id, goneId Id) (bool, error) { return false, ErrGkmUnavailable },
		heard:   func(ctx context.Context) *StorageServedMoves { return &StorageServedMoves{} },
		askedAt: (&storageWithoutRecord{}).askedAt,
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
		opener := newTestGivenOpener(phoneId, now, c.err)
		keyless, err := opener.keyless(t.Context(), state, world.laptop.sidecarId, nil)
		if err != nil || !slices.Equal(keyless, c.want) {
			t.Errorf("%s: %v, %v", c.name, keyless, err)
		}
	}
	away := errors.New("no answer")
	opener := newTestGivenOpener(phoneId, now, away)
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
		held: func(ctx context.Context, repoId Id, goneId Id) (bool, error) {
			if repoId != keyless || goneId != laptopId {
				t.Errorf("gkm was asked who has the keys of %s without %s", repoId, goneId)
			}
			return false, nil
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

// A repo without a key here is given up only where it's known that the lost device alone has it: gkm says so, or no other device
// may read it, or each that may was heard for some minutes since and handed nothing on. Until then those are named, and a yes
// gives nothing up.
func TestStorageWithoutKeepsWhatAnotherDeviceMayRead(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted, phoneId, laptopId := world.hosted, world.hosted.owner.sidecarId, world.laptop.sidecarId
	desktop := hosted.device("desktop", hosted.ownerMemberId)
	hosted.admitDevice(hosted.owner, desktop, 0)
	vault := testConfigId("the vault")
	hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: hosted.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: hosted.header(), RepoId: vault.Bytes(), SidecarId: desktop.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	opener := newTestGivenOpener(phoneId, time.UnixMilli(hosted.log.State().timeMs), ErrGkmKeyMissing)
	check := func(at string, wantKeyless bool, wantFirst bool) {
		t.Helper()
		keyless, err := opener.keyless(t.Context(), hosted.log.State(), laptopId, nil)
		var holders *StorageMoveHoldersError
		if wantFirst {
			if !errors.As(err, &holders) || !slices.Equal(holders.RepoIds, []Id{vault}) || len(holders.Devices) != 1 || holders.Devices[0].SidecarId != desktop.sidecarId || len(keyless) != 0 {
				t.Fatalf("%s: %v, %v", at, keyless, err)
			}
			if refusal := StorageActRefusal(err); refusal == nil || refusal.Code != StorageRefusalRefused || !strings.Contains(refusal.Message, "turn them on first") {
				t.Fatalf("%s: the person is told %+v", at, refusal)
			}
			return
		}
		if err != nil || slices.Contains(keyless, vault) != wantKeyless {
			t.Fatalf("%s: %v, %v", at, keyless, err)
		}
	}
	unsaid := opener.held
	for _, held := range []bool{true, false} {
		opener.held = func(ctx context.Context, repoId Id, goneId Id) (bool, error) { return held, nil }
		check("gkm says it", !held, false)
	}
	opener.held = unsaid
	check("nobody says anything", false, true)

	askedAtMs := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC).UnixMilli()
	heard := func(now time.Duration, desktopAt time.Duration) {
		opener.heard = func(ctx context.Context) *StorageServedMoves {
			return &StorageServedMoves{NowMs: askedAtMs + now.Milliseconds(), Heard: []*StorageServedDevice{{SidecarId: desktop.sidecarId, HeardAtMs: askedAtMs + desktopAt.Milliseconds()}}}
		}
	}
	heard(0, 0)
	check("it's on at the first yes", false, true)
	heard(time.Hour, storageWithoutHeardInterval-time.Second)
	check("it was on for a moment", false, true)
	heard(time.Hour, storageWithoutHeardInterval)
	check("it was on for long enough", true, false)

	opener.askedAt = (&storageWithoutRecord{}).askedAt
	check("another yes begins anew", false, true)
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: hosted.header(), Subject: desktop.sidecarId.Bytes(), SuspendId: aclTestSuspendId("the desktop"),
	})
	check("it was suspended and may come back", false, true)
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: hosted.header(), SidecarId: desktop.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
	})
	check("it was removed", true, false)
}

// A device that was removed leaves the later ones waiting for its turn only where something of its store is known here: what it
// gave over, or a repo that nobody else brings.
func TestStorageRemovedDevicesTurnEndsWhereItBroughtNothing(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted, laptopId := world.hosted, world.laptop.sidecarId
	desktop := hosted.device("desktop", hosted.ownerMemberId)
	hosted.admitDevice(hosted.owner, desktop, 0)
	hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, hosted.hostedIndexerSet(desktop, false))
	arriving, desktops, phones := testConfigId("on its way"), testConfigId("the desktop's"), testConfigId("the phone's")
	for repoId, signer := range map[Id]testConfigDevice{arriving: world.laptop, desktops: desktop, phones: hosted.owner} {
		hosted.mustPost(signer, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: hosted.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
	}
	world.file(world.laptop, world.laptop)
	revoke := func(device testConfigDevice) {
		hosted.mustPost(hosted.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			Header: hosted.header(), SidecarId: device.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, SinceN: hosted.n,
		})
	}
	if storageRemovedBroughtNothing(hosted.log.State(), desktop.sidecarId, nil) {
		t.Error("a device that stands lost its turn")
	}
	revoke(desktop)
	for _, c := range []struct {
		name    string
		missing []Id
		want    bool
	}{
		{name: "all is there", want: true},
		{name: "another device's is on its way", missing: []Id{arriving}, want: true},
		{name: "a repo of its own", missing: []Id{arriving, desktops}},
		{name: "a repo that nobody brings", missing: []Id{phones}},
	} {
		if storageRemovedBroughtNothing(hosted.log.State(), desktop.sidecarId, c.missing) != c.want {
			t.Errorf("%s: wanted %t", c.name, c.want)
		}
	}
	revoke(world.laptop)
	if storageRemovedBroughtNothing(hosted.log.State(), laptopId, nil) {
		t.Error("what a device gave over was given up with nobody asked")
	}
	if endRemovedStorageTurn == nil {
		t.Error("no removal ends a turn")
	}
}

// The prompt of a yes that gives repos up counts what the call may give up and nothing else: each repo once, none that's
// deleted or that the log doesn't have. Another person's own stays closed.
func TestStorageLeaveCountsWhatTheYesGivesUp(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	hosted := world.hosted
	general, mail, deleted := testConfigId("a general one"), testConfigId("the mailbox"), testConfigId("deleted")
	for repoId, kind := range map[Id]protocol.RepoKind{general: protocol.RepoKind_REPO_KIND_GENERAL, mail: protocol.RepoKind_REPO_KIND_MAILBOX, deleted: protocol.RepoKind_REPO_KIND_GENERAL} {
		hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: hosted.header(), RepoId: repoId.Bytes(), Kind: kind})
	}
	hosted.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: hosted.header(), RepoId: deleted.Bytes(), DeletionId: testConfigId("a deletion").Bytes(),
	})
	acl, err := hosted.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	asked := []Id{general, mail, general, deleted, testConfigId("unknown")}
	if leave := newStorageLeave(acl, hosted.ownerMemberId, asked); !slices.Equal(leave.repoIds, []Id{general, mail}) || !slices.Equal(leave.trashNames, []string{general.String()[:8], "mail"}) {
		t.Errorf("the owner's: %+v", leave)
	}
	if leave := newStorageLeave(acl, testConfigId("another Owner"), asked); !slices.Equal(leave.repoIds, []Id{general, mail}) || !slices.Equal(leave.trashNames, []string{general.String()[:8]}) {
		t.Errorf("another Owner's: %+v", leave)
	}
	if leave := newStorageLeave(nil, Id{}, asked); len(leave.repoIds) != 4 || len(leave.trashNames) != 4 {
		t.Errorf("without a log: %+v", leave)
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
	waits := &storageWithoutRecord{MigrationId: moveId, SidecarId: laptopId, Waits: true}
	check := func(at string, wantFirst bool) {
		t.Helper()
		state := hosted.log.State()
		if none.goesOn(state, moveId) || named.goesOn(state, NewId()) || waits.goesOn(state, moveId) {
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

// The network takes a device out while it still has folders that nobody else has. The store here refuses it once its gate has
// read that, which can be a while after the log has it, as when a load of the gate failed. In between the move doesn't end as
// one that brought them, so the person's other device is asked whether to go on without this one. Once it had brought them
// all, its move ends as any does.
func TestTheMoveOfADeviceThatWasTakenOutDoesNotEndWithWhatItAloneHas(t *testing.T) {
	ctx := t.Context()
	for _, c := range []struct {
		name string
		out  func(net *testConfigNet, desktop testConfigDevice)
		step SidecarMigrationStep
		away bool
	}{
		{name: "removed", step: SidecarMigrationStepNone, away: true, out: func(net *testConfigNet, desktop testConfigDevice) {
			net.mustPost(desktop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		}},
		{name: "suspended", step: SidecarMigrationStepNone, away: true, out: func(net *testConfigNet, desktop testConfigDevice) {
			net.mustPost(desktop, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
				Header: net.header(), Subject: net.owner.sidecarId.Bytes(), SuspendId: testConfigId("the suspension").Bytes(),
			})
		}},
		{name: "removed after its last folder", step: SidecarMigrationStepFreed, out: func(net *testConfigNet, desktop testConfigDevice) {
			net.mustPost(desktop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		}},
	} {
		world := newStorageMergeHomeWorld(t)
		net := world.home
		desktop := net.device("desktop", net.ownerMemberId)
		net.admitDevice(net.owner, desktop, 0)
		repoId := testConfigId("a folder that only this device has")
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		})
		c.out(net, desktop)

		home := world.atHome()
		mover := home.sidecar
		mover.setAuthority(&storageJoinTestAuthority{testActAuthority: &testActAuthority{}, state: net.log.State()})
		engine := mover.StorageMigrations()
		if engine == nil {
			t.Fatal("the migration engine did not open")
		}
		migration := testStorageMove(StorageMoveStageFiles)
		migration.Upgrade = &SidecarMigrationToHosted{LogMoveId: NewId()}
		migration.Repos = []*SidecarMigrationRepo{{RepoId: repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL, Admin: true, Step: c.step}}
		migration.Source = StorageStoreRef{Mode: StorageModeNetwork, HolderId: &net.owner.sidecarId, GenesisSha256: net.chain0()}
		// as its gate judges by the log before the removal
		behind := &testUpgradeStore{t: t, state: protocol.EvsRepoState_EVS_REPO_ACTIVE}
		run := &storageUpgradeRun{
			mover: &storageTeamMover{sidecar: mover}, engine: engine, migration: migration,
			held: &storageUpgradeSource{
				service: home.service(), ref: migration.Source, state: net.log.State(),
				identity: &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()},
			},
			source:      evsTestPipeClient(t, behind, evsTestDiskStore(t), nil),
			destination: evsTestPipeClient(t, http.NotFoundHandler(), evsTestDiskStore(t), nil),
		}
		err := run.moveFiles(ctx)
		if c.away != errors.Is(err, ErrStorageMoveAway) || !c.away && err != nil {
			t.Errorf("%s: the files' stage ended with: %v", c.name, err)
		}
		if repo := migration.repo(repoId); repo == nil || repo.Stays != nil || migration.Upgrade.Closed == c.away {
			t.Errorf("%s: the folder is %+v, the store closed to new ones: %t", c.name, repo, migration.Upgrade.Closed)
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
