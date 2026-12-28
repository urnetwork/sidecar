//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Whether a silent holder is silent for everybody, and whether its storage goes on elsewhere already (storage_take_where.go).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Every member's device is asked, and one that reaches the holder, or knows the storage at another device, stops the taking over
// before anybody is signed out. What is older than this device's own log stops nothing.
func TestEveryMembersDeviceIsAskedWhereTheStorageIs(t *testing.T) {
	for _, one := range []struct {
		name   string
		answer func(take *storageTakeTestCopy, otherId Id, answer *storageCopyAnswer)
		away   bool
		want   error
	}{
		{name: "away", away: true},
		{name: "the holder is silent for it too", answer: func(*storageTakeTestCopy, Id, *storageCopyAnswer) {}},
		{name: "the holder answers it", answer: func(_ *storageTakeTestCopy, _ Id, answer *storageCopyAnswer) { answer.HolderAnswers = true }, want: errStorageHolderStands},
		{name: "it uses the storage at another device", answer: func(_ *storageTakeTestCopy, otherId Id, answer *storageCopyAnswer) {
			answer.StoreHolderId, answer.LogVersion, answer.HolderAnswers = &otherId, answer.LogVersion+1, true
		}, want: errStorageTakenAlready},
		{name: "it still uses the storage where it was before", answer: func(_ *storageTakeTestCopy, otherId Id, answer *storageCopyAnswer) {
			answer.StoreHolderId, answer.HolderAnswers = &otherId, true
		}},
		{name: "it goes over to another device", answer: func(_ *storageTakeTestCopy, otherId Id, answer *storageCopyAnswer) { answer.TakenById = &otherId }, want: errStorageTakenAlready},
		{name: "it goes over to this device", answer: func(take *storageTakeTestCopy, _ Id, answer *storageCopyAnswer) {
			answer.TakenById = &take.keeper.sidecarId
		}},
		{name: "its own copy took the storage over", answer: func(_ *storageTakeTestCopy, otherId Id, answer *storageCopyAnswer) {
			answer.TakeOverId, answer.TakeOverSwitched = &otherId, true
		}, want: errStorageTakenAlready},
		{name: "it is of another network's storage", answer: func(_ *storageTakeTestCopy, _ Id, answer *storageCopyAnswer) {
			answer.GenesisSha256, answer.HolderAnswers = make([]byte, 32), true
		}},
	} {
		take := newStorageTakeTestCopy(t, false)
		sidecar, log := take.device.sidecar, take.world.net
		memberId := NewId()
		log.admitMember(log.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		member := log.device("a member's device", memberId)
		log.admitDevice(log.owner, member, 0)
		take.device.ownIsland(log)
		state, err := sidecar.verifiedConfigState()
		if err != nil {
			t.Fatal(err)
		}
		inUse, _ := sidecar.storageCopiesOf()
		askedIds, asksLock := []Id{}, sync.Mutex{}
		sidecar.storageCopies().ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
			if ask.Ask != storageCopyAskPart || !ask.Holder {
				t.Errorf("%s: asked %+v", one.name, ask)
			}
			asksLock.Lock()
			askedIds = append(askedIds, sidecarId)
			asksLock.Unlock()
			if sidecarId != member.sidecarId || one.away {
				return nil, errors.New("away")
			}
			answer := &storageCopyAnswer{StoreHolderId: inUse.HolderId, GenesisSha256: inUse.GenesisSha256, LogVersion: state.Pin().GetVersion()}
			one.answer(take, NewId(), answer)
			return answer, nil
		}
		if err := sidecar.checkStorageElsewhere(t.Context(), state, inUse); !errors.Is(err, one.want) || one.want == nil && err != nil {
			t.Errorf("%s: %v, want %v", one.name, err, one.want)
		}
		if one.want == nil && (!slices.Contains(askedIds, member.sidecarId) || !slices.Contains(askedIds, log.owner.sidecarId) || len(askedIds) != 2) {
			t.Errorf("%s: asked %v", one.name, askedIds)
		}
	}
}

// A device that lists the network's storage and doesn't answer may have taken it over: nobody is signed out, and a copy whose turn
// it is waits, until that device answered or was removed.
func TestADeviceThatListsTheStorageAndDoesntAnswerIsWaitedFor(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, ask := take.device.sidecar, take.ask()
	take.device.holders.switchOff(take.anotherTakesOver().sidecarId)
	inUse, _ := sidecar.storageCopiesOf()
	state, err := sidecar.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	if err := sidecar.checkStorageElsewhere(t.Context(), state, inUse); !errors.Is(err, errStorageTakeWaits) {
		t.Errorf("before anybody signs: %v", err)
	}
	unended := *ask
	unended.HolderEnded = false
	if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, &unended); !errors.Is(err, errStorageTakeWaits) {
		t.Errorf("the copy's device: %v", err)
	}
	if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, ask); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); !errors.Is(err, errStorageTakeNoAnswer) {
		t.Errorf("a copy whose turn it is: %v", err)
	}
	if kept := take.record().Take; kept.Stage != storageTakeAsked {
		t.Errorf("it goes on: %+v", kept)
	}
}

// The look before the sign-out opens the copy and leaves it as it was, for the next pass as for the yes that comes after it.
func TestTheLookBeforeTheSignOutLeavesTheCopyAsItWas(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	sidecar, ask := take.device.sidecar, take.ask()
	ask.HolderEnded = false
	if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, ask); err != nil {
		t.Fatal(err)
	}
	copied, err := sidecar.openOwnStorageCopy(t.Context(), take.record().Own)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := sidecar.readOwnStorageCopy(t.Context(), copied)
	if err != nil || answer.TipVersion != take.answer.TipVersion || !slices.Equal(answer.ContentSha256, take.answer.ContentSha256) {
		t.Errorf("the copy holds %+v, %v", answer, err)
	}
	if _, err := copied.backend.ReadControl(t.Context(), configSequencerControlName(take.world.net.networkId)); err == nil {
		t.Error("the look left a mark of the log's")
	}
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, take.ask()); err != nil {
		t.Errorf("the yes after it: %v", err)
	}
}

// A device that stays apart from where the storage goes on says so on the storage's page: one that read more of the log than the
// device which has the storage now, for as long as that lasts, and the old holder that is out of the network.
func TestADeviceThatStaysApartFromTheStorageSaysSo(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	other := take.anotherTakesOver()
	// read here, and not where the storage goes on
	log.admitDevice(log.owner, log.device("a device that the new holder never heard of", log.ownerMemberId), 0)
	take.device.ownIsland(log)
	settings, device := sidecar.storageJoinSettings()
	if sidecar.followStoreTakenOver(t.Context(), settings, device) {
		t.Fatal("it goes over to a log that ends before its own")
	}
	if apart := sidecar.StorageStatus().Apart; apart != StorageApartFurther {
		t.Errorf("a device that read more: %q", apart)
	}
	take.device.holders.stores[other.sidecarId].publish(log)
	if !sidecar.followStoreTakenOver(t.Context(), settings, device) {
		t.Fatal("it stays, though the other log has all of its own by now")
	}
	if apart := sidecar.storageApart(); apart != "" {
		t.Errorf("a device that goes over: %q", apart)
	}

	sidecar = newStorageTakeTestCopy(t, false).device.sidecar
	inUse, _ := sidecar.storageCopiesOf()
	sidecar.stateLock.Lock()
	sidecar.identity.SidecarId = *inUse.HolderId
	sidecar.stateLock.Unlock()
	for _, one := range []struct {
		lifecycle sidecarLifecycle
		want      string
	}{
		{lifecycle: sidecarLifecycle{state: SidecarStateOffline, generation: 1}, want: ""},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonExpired, generation: 1}, want: ""},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonRefused, generation: 1}, want: StorageApartSignedOut},
		{lifecycle: sidecarLifecycle{state: SidecarStateUnenrolled, reason: SidecarReasonSessionEnded, generation: 1}, want: StorageApartSignedOut},
	} {
		sidecar.stateLock.Lock()
		sidecar.lifecycle = one.lifecycle
		sidecar.stateLock.Unlock()
		if apart := sidecar.StorageStatus().Apart; apart != one.want {
			t.Errorf("a holder that is %+v: %q, want %q", one.lifecycle, apart, one.want)
		}
	}
}

// A copy without what the holder's disk didn't give never counts as one that has everything.
func TestACopyThatLacksWhatDidntReadIsNotCurrent(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar := take.device.sidecar
	copied, err := sidecar.openOwnStorageCopy(t.Context(), take.record().Own)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	state, err := copied.state(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := sidecar.readOwnStorageCopy(t.Context(), copied); err != nil || answer.State != StorageCopyCurrent {
		t.Fatalf("a copy of all: %+v, %v", answer, err)
	}
	state.UnreadCount, state.Unread = 1, []*storageCopyUnread{{Key: "seg/what the disk lost", Kept: true}}
	if err := copied.writeState(t.Context(), state); err != nil {
		t.Fatal(err)
	}
	answer, err := sidecar.readOwnStorageCopy(t.Context(), copied)
	if err != nil || answer.State != StorageCopyPartial || answer.HolderUnreadCount != 1 || len(answer.HolderUnread) != 1 {
		t.Fatalf("a copy that lacks something: %+v, %v", answer, err)
	}
	away := errors.New("away")
	if err := sidecar.noteStorageCopy(answer, away); !errors.Is(err, away) {
		t.Fatal(err)
	}
	if own := sidecar.ownStorageCopyAnswer(take.record()); own.State != StorageCopyBehind || own.HolderUnreadCount != 1 {
		t.Errorf("once its holder is away: %+v", own)
	}
}
