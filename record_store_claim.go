//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"sync"
)

var errRecordStoreClaimed = errors.New("record: store already claimed")

// One private attempt in an already exclusive instance. This does not
// arbitrate other instances or writers that never consult the claim.
type recordStoreClaim struct {
	instance  *SidecarInstance
	networkId Id
	lifetime  *evsReceiptLifetime
	done      chan struct{}
	retire    sync.Once
}

// Acquire before admitting writer work or preparing the receipt gate.
// Different descriptors can name the same durable record prefix. The
// caller owns writerDone and must release even an unactivated attempt.
func (self *SidecarInstance) claimRecordStore(store SidecarStore, client *EvsClient, writerDone <-chan struct{}) (*recordStoreClaim, error) {
	if self == nil || self.ctx == nil || self.state == nil {
		return nil, ErrSidecarClosed
	}
	sealed, ok := store.(*sealedStore)
	if !ok || !recordPinsOnDisk(sealed) || sealed.instance != self || sealed.networkId == nil ||
		sealed.directory != recordComponentName || sealed.class != recordComponentName {
		return nil, errRecordPayloadMode
	}
	networkId := *sealed.networkId
	if networkId == (Id{}) || client == nil || client.args == nil || client.NetworkId() != networkId {
		return nil, errRecordPayloadMode
	}
	closed := self.ctx.Done()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-closed:
		return nil, ErrSidecarClosed
	default:
	}
	if err := self.stateError(); err != nil {
		return nil, err
	}
	if self.recordStoreClaims[networkId] != nil {
		return nil, errRecordStoreClaimed
	}
	lifetime, err := newEvsReceiptLifetime(client, writerDone)
	if err != nil {
		return nil, err
	}
	// Cancellation precedes the instance's keychain teardown. A claim
	// admitted before cancellation still owns its slot through release.
	select {
	case <-closed:
		return nil, ErrSidecarClosed
	default:
	}
	if self.recordStoreClaims == nil {
		self.recordStoreClaims = make(map[Id]<-chan struct{})
	}
	claim := &recordStoreClaim{
		instance: self, networkId: networkId, lifetime: lifetime, done: make(chan struct{}),
	}
	self.recordStoreClaims[networkId] = claim.done
	return claim, nil
}

// Stop admission without waiting for the calling receipt. Only the
// lifetime's joint completion permits reuse. A canceled observer has
// no part in this finalization.
func (self *recordStoreClaim) release() <-chan struct{} {
	self.retire.Do(func() {
		done := self.lifetime.stop()
		go func() {
			<-done
			instance := self.instance
			instance.stateLock.Lock()
			defer instance.stateLock.Unlock()
			if instance.recordStoreClaims[self.networkId] == self.done {
				delete(instance.recordStoreClaims, self.networkId)
				if len(instance.recordStoreClaims) == 0 {
					instance.recordStoreClaims = nil
				}
			}
			close(self.done)
		}()
	})
	return self.done
}
