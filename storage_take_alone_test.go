//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Two copies of one storage, and two yeses (storage_take_alone.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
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
		// and what it says once this one's record is past the first question, nil for the same
		again  func(genesis []byte) (*storageCopyAnswer, error)
		goesOn bool
	}{
		"it takes nothing over": {answer: func([]byte) (*storageCopyAnswer, error) { return &storageCopyAnswer{}, nil }, again: nil, goesOn: true},
		"it can't be reached":   {answer: func([]byte) (*storageCopyAnswer, error) { return nil, errors.New("away") }, again: nil, goesOn: true},
		"its yes is the later one": {answer: func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &high, GenesisSha256: genesis}, nil
		}, again: nil, goesOn: true},
		"its yes is the first one": {answer: func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &low, GenesisSha256: genesis}, nil
		}, again: nil, goesOn: false},
		"it asked before this did": {answer: func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &high, TakeOverAlone: true, GenesisSha256: genesis}, nil
		}, again: nil, goesOn: false},
		"it takes another log over": {answer: func([]byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &low, TakeOverAlone: true, GenesisSha256: otherLog[:]}, nil
		}, again: nil, goesOn: true},
		"its yes came after the question, and is the first one": {answer: func([]byte) (*storageCopyAnswer, error) { return &storageCopyAnswer{}, nil }, again: func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &low, GenesisSha256: genesis}, nil
		}, goesOn: false},
		"it is past the question too, and is the first one": {answer: func(genesis []byte) (*storageCopyAnswer, error) { return &storageCopyAnswer{}, nil }, again: func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &low, TakeOverAlone: true, GenesisSha256: genesis}, nil
		}, goesOn: false},
		"it is past the question too, and is the later one": {answer: func(genesis []byte) (*storageCopyAnswer, error) { return &storageCopyAnswer{}, nil }, again: func(genesis []byte) (*storageCopyAnswer, error) {
			return &storageCopyAnswer{TakeOverId: &high, TakeOverAlone: true, GenesisSha256: genesis}, nil
		}, goesOn: true},
	} {
		take := newStorageTakeTestCopy(t, false)
		sidecar, otherId, ask := take.device.sidecar, NewId(), take.ask()
		ask.TakeOverId = storageTakeTestId(0x80)
		take.designate(take.keeper.sidecarId, otherId)
		asked := 0
		sidecar.storageCopies().ask = func(ctx context.Context, sidecarId Id, copyAsk *storageCopyAsk) (*storageCopyAnswer, error) {
			if sidecarId != otherId || copyAsk.Ask != storageCopyAskPart {
				t.Errorf("%s: %s was asked for %q", name, sidecarId, copyAsk.Ask)
			}
			asked += 1
			if answer := sidecar.takePartAnswer(); answer.TakeOverId == nil || *answer.TakeOverId != ask.TakeOverId || answer.TakeOverAlone != (asked == 2) {
				// the other one would not hear of this one, or not know how far it is
				t.Errorf("%s: while it asks for time %d, this device says %+v", name, asked, answer)
			}
			if asked == 2 && test.again != nil {
				return test.again(ask.GenesisSha256)
			}
			return test.answer(ask.GenesisSha256)
		}
		if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, ask); err != nil {
			t.Fatal(name+":", err)
		}
		if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
			t.Fatal(name+":", err)
		}
		kept := take.record().Take
		times := 1
		if test.goesOn || test.again != nil {
			times = 2
		}
		if asked != times || test.goesOn != (kept.Stage == storageTakeSwitch) || !test.goesOn && kept.RefusalMessage != errStorageTakeSecond.Message {
			t.Fatalf("%s: asked %d times: %+v", name, asked, kept)
		}
		if !test.goesOn && !equalConfigAdoptionPin(take.log().Pin(), take.world.net.statesAt[take.copiedThrough].Pin()) {
			t.Error(name + ": the refused copy's log changed")
		}
		if answer := sidecar.takePartAnswer(); test.goesOn && !answer.TakeOverAlone {
			t.Errorf("%s: past the question it says %+v", name, answer)
		}
	}
}

// Two devices that each keep a copy get a yes of the same moment: one takes the storage over, and the other keeps a copy whose
// log is as it was.
func TestOfTwoCopysDevicesAskedAtOnceOneTakesTheStorageOver(t *testing.T) {
	low, high := storageTakeTestId(1), storageTakeTestId(0xfe)
	for name, between := range map[string]bool{"both have their yes before either asks": false, "the second yes comes as the first one's device asks": true} {
		t.Log(name)
		func() {
			takes := newStorageTakeTestCopies(t)
			owner := takes[0].world.net.owner.sidecarId
			asks := []*storageTakeAsk{takes[0].ask(), takes[1].ask()}
			asks[0].TakeOverId, asks[1].TakeOverId = low, high
			yes := func(i int) {
				t.Helper()
				if err := takes[i].device.sidecar.takeStorageOver(t.Context(), owner, asks[i]); err != nil {
					t.Error(err)
				}
			}
			step := func(i int) {
				if _, err := takes[i].device.sidecar.stepStorageTake(t.Context(), takes[i].record().Take); err != nil {
					t.Error(err)
				}
			}
			yes(1)
			if between {
				copies := takes[1].device.sidecar.storageCopies()
				reaches, answered := copies.ask, sync.OnceFunc(func() { yes(0) })
				copies.ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
					answer, err := reaches(ctx, sidecarId, ask)
					answered()
					return answer, err
				}
				step(1)
				step(0)
			} else {
				yes(0)
				group := sync.WaitGroup{}
				for i := range takes {
					group.Go(func() { step(i) })
				}
				group.Wait()
			}
			if kept := takes[0].record().Take; kept.Stage != storageTakeSwitch {
				t.Errorf("the first yes: %+v", kept)
			}
			record := takes[1].record()
			if record.Take.Stage != storageTakeRefused || record.Take.RefusalMessage != errStorageTakeSecond.Message || record.Own == nil {
				t.Errorf("the second yes: %+v, its copy %+v", record.Take, record.Own)
			}
			if !equalConfigAdoptionPin(takes[1].log().Pin(), takes[1].world.net.statesAt[takes[1].copiedThrough].Pin()) {
				t.Error("the second copy's log changed")
			}
		}()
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

// Each other device goes over to it by itself, and notes its part, though the log was folded more often meanwhile than a state
// keeps the chain of.
func TestADeviceGoesOverToTheCopyThatTookOver(t *testing.T) {
	for _, foldCount := range []int{0, 3} {
		t.Logf("%d folds after what the device read", foldCount)
		func() {
			take := newStorageTakeTestCopy(t, true)
			log, own := take.world.net, take.read().State().Pin()
			if _, silentFor := take.device.sidecar.silentNetworkStore(); silentFor == nil {
				t.Fatal("the holder answers")
			}
			other := take.anotherTakesOver()
			for i := range foldCount {
				log.admitDevice(log.owner, log.device(fmt.Sprintf("a device before fold %d", i), log.ownerMemberId), 0)
				if verdict := log.fold(log.owner, log.n, uint64(i)+2); !verdict.Accepted() {
					t.Fatalf("a fold: %v", verdict)
				}
			}
			if state := log.log.State(); state.OnChain(own) != (foldCount == 0) {
				t.Fatalf("after %d folds the state has the device's pin: %t", foldCount, state.OnChain(own))
			}
			take.device.holders.stores[other.sidecarId].publish(log)
			settings, device := take.device.sidecar.storageJoinSettings()
			if !take.device.sidecar.followStoreTakenOver(t.Context(), settings, device) {
				t.Fatal("it stays with the lost one")
			}
			if part := take.record().Part; part == nil || part.HolderId != other.sidecarId || !bytes.Equal(part.GenesisSha256, storageJoinTestGenesis(log)) {
				t.Fatalf("its part: %+v", part)
			}
		}()
	}
}

// Another copy took the storage over, and this device hasn't gone over to it so far: nobody signs a second one.
func TestAStorageThatWasTakenOverIsNotTakenAgain(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	ask := take.ask()
	other := take.anotherTakesOver()
	inUse, _ := sidecar.storageCopiesOf()
	if takenBy, unreadIds, err := sidecar.storageTakenOverBy(t.Context(), inUse); err != nil || takenBy == nil || *takenBy != other.sidecarId || len(unreadIds) != 0 {
		t.Fatalf("a storage that was taken over: %v %v %v", takenBy, unreadIds, err)
	}
	state, err := sidecar.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	if err := sidecar.checkStorageElsewhere(t.Context(), state, inUse); !errors.Is(err, errStorageTakenAlready) {
		t.Errorf("before anybody signs: %v", err)
	}
	if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, ask); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	if kept := take.record().Take; kept.Stage != storageTakeRefused || !strings.Contains(kept.RefusalMessage, "goes on with the network's storage, so this copy stays a copy") {
		t.Fatalf("a second one: %+v", kept)
	}
	if !equalConfigAdoptionPin(take.log().Pin(), log.statesAt[take.copiedThrough].Pin()) {
		t.Error("the refused copy's log changed")
	}
}
