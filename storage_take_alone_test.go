//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Two copies of one storage, and two yeses (storage_take_alone.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An id below, or above, every other.
func storageTakeTestId(first byte) Id {
	id := Id{}
	for i := range id {
		id[i] = first
	}
	return id
}

func TestOfTwoCopiesOneTakesTheStorageOver(t *testing.T) {
	low, high := storageTakeTestId(1), storageTakeTestId(0xfe)
	otherLog := sha256.Sum256([]byte("another log"))
	for name, test := range map[string]struct {
		// what the other copy's device says of its own taking over
		answer func(genesis []byte) (*storageCopyAnswer, error)
		goesOn bool
	}{
		"it takes nothing over": {func([]byte) (*storageCopyAnswer, error) { return &storageCopyAnswer{}, nil }, true},
		"it can't be reached":   {func([]byte) (*storageCopyAnswer, error) { return nil, errors.New("away") }, true},
		"its yes is the later one": {func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &high, GenesisSha256: genesis}, nil
		}, true},
		"its yes is the first one": {func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &low, GenesisSha256: genesis}, nil
		}, false},
		"it asked before this did": {func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &high, TakeOverAlone: true, GenesisSha256: genesis}, nil
		}, false},
		"it takes another log over": {func([]byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &low, TakeOverAlone: true, GenesisSha256: otherLog[:]}, nil
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			take := newStorageTakeTestCopy(t, false)
			sidecar, otherId, ask := take.device.sidecar, NewId(), take.ask()
			ask.TakeOverId = storageTakeTestId(0x80)
			take.designate(take.keeper.sidecarId, otherId)
			asked := 0
			sidecar.storageCopies().ask = func(ctx context.Context, sidecarId Id, copyAsk *storageCopyAsk) (*storageCopyAnswer, error) {
				if sidecarId != otherId || copyAsk.Ask != storageCopyAskPart {
					t.Errorf("%s was asked for %q", sidecarId, copyAsk.Ask)
				}
				asked += 1
				if answer := sidecar.takePartAnswer(); answer.TakeOverId == nil || *answer.TakeOverId != ask.TakeOverId || answer.TakeOverAlone {
					// the other one would not hear of this one, or take it for one that is past the question
					t.Errorf("while it asks, this device says %+v", answer)
				}
				return test.answer(ask.GenesisSha256)
			}
			if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, ask); err != nil {
				t.Fatal(err)
			}
			if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
				t.Fatal(err)
			}
			kept := take.record().Take
			if asked != 1 || test.goesOn != (kept.Stage == storageTakeSwitch) || !test.goesOn && kept.RefusalMessage != errStorageTakenAlready.Message {
				t.Fatalf("asked %d times: %+v", asked, kept)
			}
			if answer := sidecar.takePartAnswer(); test.goesOn && !answer.TakeOverAlone {
				t.Errorf("past the question it says %+v", answer)
			}
		})
	}
}

// Another copy's device takes the storage over: the log names it and no more the lost one, and it serves and lists the log.
func (self *storageTakeTestCopy) anotherTakesOver() testConfigDevice {
	self.t.Helper()
	log, holder := self.world.net, self.world.holder
	other := log.device("keeper of another copy", log.ownerMemberId)
	log.admitDevice(log.owner, other, 0)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(other))
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: log.header(), SidecarId: holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	self.device.holders.serve(other.sidecarId, newStorageJoinTestStore(log))
	genesis := storageJoinTestGenesis(log)
	self.device.listing.set(storageJoinTestEntry(holder, SocketStoreAppModeNetwork, genesis), storageJoinTestEntry(other, SocketStoreAppModeNetwork, genesis))
	return other
}

// Each other device goes over to it by itself, and notes its part.
func TestADeviceGoesOverToTheCopyThatTookOver(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	if _, silentFor := take.device.sidecar.silentNetworkStore(); silentFor == nil {
		t.Fatal("the holder answers")
	}
	other := take.anotherTakesOver()
	settings, device := take.device.sidecar.storageJoinSettings()
	if !take.device.sidecar.followStoreTakenOver(t.Context(), settings, device) {
		t.Fatal("it stays with the lost one")
	}
	if part := take.record().Part; part == nil || part.HolderId != other.sidecarId || !bytes.Equal(part.GenesisSha256, storageJoinTestGenesis(take.world.net)) {
		t.Fatalf("its part: %+v", part)
	}
}

// Another copy took the storage over, and this device hasn't gone over to it so far: nobody signs a second one.
func TestAStorageThatWasTakenOverIsNotTakenAgain(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	ask := take.ask()
	take.anotherTakesOver()
	inUse, _ := sidecar.storageCopiesOf()
	if taken, err := sidecar.storageTakenOverBy(t.Context(), inUse); err != nil || !taken {
		t.Fatalf("a storage that was taken over: %t %v", taken, err)
	}
	if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, ask); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	if kept := take.record().Take; kept.Stage != storageTakeRefused || kept.RefusalMessage != errStorageTakenAlready.Message {
		t.Fatalf("a second one: %+v", kept)
	}
	if !equalConfigAdoptionPin(take.log().Pin(), log.statesAt[take.copiedThrough].Pin()) {
		t.Error("the refused copy's log changed")
	}
}
