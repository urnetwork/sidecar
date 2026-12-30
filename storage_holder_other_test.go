//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// A device that our servers have as the storage's and that this device's log doesn't name (storage_holder_other.go). Synthetic
// values only.

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A yes to a copy that never read of the last holder is refused by that one, which the page then shows. Only the person's word
// about that very device signs it out, and the same yes goes on after it. An agent never says it.
func TestACopyGoesOnAfterTheWordOnADeviceItNeverReadOf(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar, holderId, keeperId, laterId := take.device.sidecar, take.world.holder.sidecarId, take.keeper.sidecarId, NewId()
	take.holderIsSilent(sidecar.storageCopies().settings.SilentTime)
	sidecar.sidecarApi = newTestAloneIdentities(t, nil, []Id{laterId})
	copies, state, content := sidecar.storageCopies(), take.world.net.log.State(), sha256.Sum256([]byte("what the copy holds"))
	ended := [][]Id{}
	copies.endSignIns = func(ctx context.Context, signInIds []Id, succession *storageSuccession) error {
		ended = append(ended, signInIds)
		if succession != nil && len(ended) == 1 {
			return &storageSuccessorError{SuccessorId: laterId}
		}
		if succession == nil && !slices.Equal(signInIds, []Id{laterId}) {
			t.Errorf("signed out by the word: %v", signInIds)
		}
		return nil
	}
	copies.ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
		if ask.TakeOver != nil && ask.TakeOver.HolderEnded {
			return &storageCopyAnswer{TakeOverId: &ask.TakeOver.TakeOverId, TakeOverSwitched: true}, nil
		}
		return &storageCopyAnswer{TakeOverId: &ask.TakeOver.TakeOverId, TakeOverReady: true}, nil
	}
	yes := func() error {
		ask := take.askOver(content[:])
		ask.HolderEnded = false
		return sidecar.beginStorageTake(t.Context(), state, keeperId, ask, nil)
	}
	word := func(sidecarId Id, origin SidecarActOrigin) error {
		return sidecar.ActOnStorageCopies(t.Context(), &StorageCopiesAct{Act: StorageCopiesActHolderLost, SidecarId: &sidecarId}, origin, nil)
	}

	if err := word(laterId, SidecarActConfirmed); err == nil || len(ended) != 0 {
		t.Fatalf("a device that our servers never named was signed out: %v, %v", ended, err)
	}
	if err := yes(); !errors.Is(err, errStorageTakenAlready) || StorageActRefusal(err).Code != StorageRefusalOtherHolder || take.record().Drive != nil {
		t.Fatalf("a yes that our servers refuse by a later holder: %v", err)
	}
	if shown := sidecar.StorageStatus(); shown.OtherHolderId != laterId {
		t.Fatalf("the storage's state shows %+v", shown)
	}
	if page, err := sidecar.StorageCopies(t.Context()); err != nil || page.OtherHolderId == nil || *page.OtherHolderId != laterId {
		t.Fatalf("the page shows %+v, %v", page, err)
	}
	for _, one := range []struct {
		sidecarId Id
		origin    SidecarActOrigin
	}{
		{sidecarId: laterId, origin: SidecarActMcp},
		{sidecarId: holderId, origin: SidecarActConfirmed},
		{sidecarId: NewId(), origin: SidecarActConfirmed},
	} {
		if err := word(one.sidecarId, one.origin); err == nil || len(ended) != 1 {
			t.Fatalf("a word on %s by %v signed out %v: %v", one.sidecarId, one.origin, ended, err)
		}
	}
	if err := word(laterId, SidecarActConfirmed); err != nil || len(ended) != 2 || sidecar.StorageStatus().OtherHolderId != (Id{}) {
		t.Fatalf("the person's word: %v, signed out %v", err, ended)
	}
	if err := yes(); err != nil || len(ended) != 3 || !slices.Equal(ended[2], []Id{holderId}) {
		t.Fatalf("the same yes again: %v, signed out %v", err, ended)
	}
	if drive := take.record().Drive; drive == nil || drive.Stage != storageDriveAsked {
		t.Fatalf("the yes stands at %+v", drive)
	}
}

// Another Owner's device that the log names is removed in the list of devices, so no page asks about it. One that was removed
// there and that our servers still have is asked about, since the list doesn't show it any more.
func TestOnlyADeviceThatTheLogDoesntNameIsAskedAbout(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar, log := take.device.sidecar, take.world.net
	if sidecar.noteStorageOtherHolder(t.Context(), nil, take.keeper.sidecarId) || sidecar.noteStorageOtherHolder(t.Context(), nil, sidecar.currentIdentity().SidecarId) ||
		sidecar.StorageStatus().OtherHolderId != (Id{}) {
		t.Fatalf("the page asks about %s", sidecar.StorageStatus().OtherHolderId)
	}
	log.mustPost(log.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, log.revocation(take.keeper, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if !sidecar.noteStorageOtherHolder(t.Context(), log.log.State(), take.keeper.sidecarId) || sidecar.StorageStatus().OtherHolderId != take.keeper.sidecarId {
		t.Fatalf("the page asks about %s", sidecar.StorageStatus().OtherHolderId)
	}
}

// A device that our servers were told of and that is removed before it had the storage leaves the one that has it as theirs. The
// removal of any other device tells them nothing.
func TestARemovedNextHolderLeavesTheOneThatHasTheStorage(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar, log, holderId := take.device.sidecar, take.world.net, take.world.holder.sidecarId
	next := log.device("the next holder", log.ownerMemberId)
	log.admitDevice(log.owner, next, 0)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(next))
	api := &testStorageHolderApi{named: StorageHolderNamed{HolderId: next.sidecarId}}
	api.install(sidecar)
	state := log.log.State()
	sidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: state})

	sidecar.keepHolderAfterRemoval(t.Context(), take.keeper.sidecarId)
	if len(api.told) != 0 {
		t.Fatalf("our servers were told %+v", api.told[0])
	}
	api.removed = []Id{next.sidecarId}
	sidecar.keepHolderAfterRemoval(t.Context(), next.sidecarId)
	if api.named.HolderId != holderId {
		t.Fatalf("our servers have %s, told %d times", api.named.HolderId, len(api.told))
	}
	// one that had the storage and is lost leaves nobody
	told := len(api.told)
	sidecar.keepHolderAfterRemoval(t.Context(), holderId)
	if len(api.told) != told {
		t.Fatalf("our servers were told %+v", api.told[told])
	}
}
