//go:build !sidecar_http && !ios_extension

// Whether a silent holder is silent for everybody, and whether the network's storage already goes on elsewhere (owner decision
// 1654). An Owner's device that alone can't reach a healthy holder must not have it replaced, and neither must one that hasn't
// heard who replaced it. Both the device whose person says yes and the copy's device look, before anybody is signed out:
//
//	listed   a device that lists the network's log, serves it and is named by it has the storage. One that lists it and doesn't
//	         read may have it, so nothing is done before it answers
//	asked    every standing device of the network's members says which device has the storage as it uses it, how far it read the
//	         log, which one it is going over to, and whether the holder answers a dial it makes for this question. One that is
//	         away says nothing: our servers' order decides then (storage_take_ready.go)
//
// A device is believed only against a taking over: whatever it says, the lost holder stays until it is removed or falls silent
// for that one too, and the refusal names the device that said so.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// How many devices are asked at a time where the storage is.
const storageWhereAskCount = 64

var (
	// a device that may have the storage by now didn't answer
	errStorageTakeNoAnswer = errors.New("storage: a device that lists the network's storage didn't answer yet")
)

// Another device goes on with the storage. HolderId is that device.
type storageTakenByError struct {
	HolderId Id
	refusal  *StorageRefusalError
}

// The refusal's words.
func (self *storageTakenByError) Error() string { return self.refusal.Error() }

// The refusal with the device's name, and the one without.
func (self *storageTakenByError) Unwrap() []error {
	return []error{self.refusal, errStorageTakenAlready}
}

// The refusal for a yes that came after holderId's.
func (self *Sidecar) storageTakenBy(holderId Id) error {
	return &storageTakenByError{HolderId: holderId, refusal: &StorageRefusalError{Code: StorageRefusalRefused, Message: fmt.Sprintf(
		"%s goes on with the network's storage, so this copy stays a copy. If that device is lost too, remove it from the network, and try again",
		cmp.Or(self.storageHolderConfigName(holderId), "another device"),
	)}}
}

// Whether the holder of the network store in use, another device, answers this one now. What the link remembers can be from
// before the holder went, so it is dialed.
func (self *Sidecar) storageHolderAnswers(ctx context.Context, timeout time.Duration) bool {
	store := self.storageRemoteInUse()
	if store == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	silent := store.silentFor() != nil
	if err := store.retry(ctx); err != nil {
		return false
	}
	if silent {
		// the retry dialed
		return true
	}
	conn, err := store.dial(ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// Refuses where the holder of inUse is lost to this device alone, or another device has the storage by now, or may.
func (self *Sidecar) checkStorageElsewhere(ctx context.Context, state *ConfigState, inUse StorageStoreRef) error {
	waitCtx, cancel := context.WithTimeout(ctx, self.storageCopies().settings.TakeAnswerTime/2)
	defer cancel()
	listed := make(chan error, 1)
	go func() { listed <- self.checkStorageListed(waitCtx, state, inUse) }()
	asked := self.askStorageWhere(waitCtx, state, inUse)
	found := <-listed
	if err := ctx.Err(); err != nil {
		return err
	}
	if errors.Is(found, errStorageTakenAlready) || asked == nil && found == nil {
		return found
	}
	if asked != nil {
		return asked
	}
	self.log.Infof("[storage]whether the network's storage goes on elsewhere is not known: %s", found)
	return errStorageTakeWaits
}

// Refuses where a device serves the network's storage in the place of inUse's holder. errStorageTakeNoAnswer, or another error
// that is no refusal, where one may.
func (self *Sidecar) checkStorageListed(ctx context.Context, state *ConfigState, inUse StorageStoreRef) error {
	takenBy, unreadIds, err := self.storageTakenOverBy(ctx, inUse)
	if err != nil {
		return err
	}
	if takenBy != nil {
		return self.storageTakenBy(*takenBy)
	}
	for _, unreadId := range unreadIds {
		// a removed one can have nobody go over to it
		if row := state.SidecarRow(unreadId); row == nil || row.GetRevokedAt() == 0 {
			return errStorageTakeNoAnswer
		}
	}
	return ctx.Err()
}

// Asks each standing device of the network's members where it has the storage, and refuses by what the first says that knows
// better than this device. Nil for one that said nothing.
func (self *Sidecar) askStorageWhere(ctx context.Context, state *ConfigState, inUse StorageStoreRef) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	group, heardLock, heard := sync.WaitGroup{}, sync.Mutex{}, error(nil)
	turns := make(chan struct{}, storageWhereAskCount)
	for _, sidecarId := range storageMemberDevices(state, self.clock.Now()) {
		if sidecarId == identity.SidecarId || sidecarId == *inUse.HolderId {
			continue
		}
		group.Add(1)
		go func() {
			defer group.Done()
			turns <- struct{}{}
			defer func() { <-turns }()
			if askCtx.Err() != nil {
				return
			}
			oneCtx, cancelOne := context.WithTimeout(askCtx, self.storageCopies().settings.HolderAskTime)
			defer cancelOne()
			answer, err := self.askStorageCopy(oneCtx, sidecarId, &storageCopyAsk{Ask: storageCopyAskPart, Holder: true})
			if err != nil {
				return
			}
			if refusal := self.storageWhereRefusal(state, inUse, sidecarId, answer); refusal != nil {
				heardLock.Lock()
				defer heardLock.Unlock()
				heard = cmp.Or(heard, refusal)
				cancel()
			}
		}()
	}
	group.Wait()
	return heard
}

// What peerId's answer says against taking the place of inUse's holder, nil for nothing.
func (self *Sidecar) storageWhereRefusal(state *ConfigState, inUse StorageStoreRef, peerId Id, answer *storageCopyAnswer) error {
	if !bytes.Equal(answer.GenesisSha256, inUse.GenesisSha256) {
		return nil
	}
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	thisId, holderId := identity.SidecarId, *inUse.HolderId
	other := func(sidecarId *Id) bool { return sidecarId != nil && *sidecarId != holderId && *sidecarId != thisId }
	switch {
	case answer.TakeOverId != nil && answer.TakeOverSwitched:
		return self.storageTakenBy(peerId)
	case answer.StoreHolderId == nil:
		return nil
	case *answer.StoreHolderId != holderId:
		if other(answer.StoreHolderId) && state.Pin().GetVersion() < answer.LogVersion {
			return self.storageTakenBy(*answer.StoreHolderId)
		}
	case other(answer.TakenById):
		return self.storageTakenBy(*answer.TakenById)
	case answer.HolderAnswers:
		return &storageHolderReachedError{refusal: &StorageRefusalError{Code: StorageRefusalRefused, Message: fmt.Sprintf(
			"%s still reaches the device that keeps the network's storage, so nothing changed: check this device's connection, and try again",
			cmp.Or(self.storageHolderConfigName(peerId), "another device"),
		)}}
	}
	return nil
}

// Another device reaches the holder that is silent for this one.
type storageHolderReachedError struct {
	refusal *StorageRefusalError
}

// The refusal's words.
func (self *storageHolderReachedError) Error() string { return self.refusal.Error() }

// The refusal with the device's name, and the one without.
func (self *storageHolderReachedError) Unwrap() []error {
	return []error{self.refusal, errStorageHolderStands}
}

// The standing devices of the network's members at state: persons' own, no enclave, browser or paired one, and none that goes
// with its session.
func storageMemberDevices(state *ConfigState, now time.Time) []Id {
	nowMs := max(state.timeMs, now.UnixMilli())
	return slices.DeleteFunc(state.SidecarIds(), func(sidecarId Id) bool {
		row, standing := state.standingSidecar(sidecarId, nowMs)
		_, enclave := ConfigRowEnclaveAdmission(row)
		return !standing || enclave || !configRowMemberDevice(row) || configRowPaired(row) || row.GetEphemeral() || state.Suspended(sidecarId)
	})
}
