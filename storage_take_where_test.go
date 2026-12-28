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
