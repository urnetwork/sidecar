// The removals that go to api again after a restore (owner decision 1592; §7.10's Community paragraph, §19.10). A
// restore brings api's rows back as a backup held them, so on Community a removal that api carried out since the backup
// is undone there: its device's client is active again, and the sign-in of its app too. Our servers hold no log of the
// network that would tell them. The device that signed the removal has it, in the log that it verified:
//
//	since   while an operator has it so (sidecar.yml's restored_since), GET /sidecar/limits says since when api's rows may
//	        be missing something, the backup's time (sidecarLimitsAnswer.RestoredSinceMs). Every device asks for its limits as it
//	        starts and each quarter of an hour (runStorageLimits), and only with them it knows where its log lies
//	which   every statement of this device alone that removes a client at api (sidecarRemovesAtApi), that took effect in its
//	        verified log, and that the log dates from then on, sidecarRemoveAgainMargin earlier for the clocks' sake. api
//	        takes a signed removal from its signer alone, so no other device could send it
//	how     each is kept and posted as a new one is (identity_remove_api.go): the same bytes, with the devices that the log
//	        admits now. api judges it as any other. One that it carried out before the backup does nothing, and one since
//	        whose record came back ends its sign-in again, in case that end didn't come back
//	until   api took each, once in a run of this Sidecar. One that api refuses goes again after
//	        sidecarRemoveAgainRetryTimeout, whatever the refusal: api may know the removed device, or this one, only once
//	        its binding is back
//
// A revocation that is still pending has its removal kept beside it or answered already, and one whose signer is gone is
// for the network's owner to sign again: nobody else's word for it is taken.
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
)

const (
	// How long before the backup's time a removal is still sent again: a person's own device dates the log, by its clock.
	// One sent for nothing does nothing.
	sidecarRemoveAgainMargin = 24 * time.Hour
	// When a removal goes again that api refused.
	sidecarRemoveAgainRetryTimeout = time.Hour
)

// What api said of a restore, and the removals it has answered since. In memory alone: to send one again is harmless.
type sidecarRemovesAgain struct {
	stateLock sync.Mutex
	// the newest time api named, unix milliseconds
	sinceMs int64
	// a round runs
	running bool
	// by statement id, of the restore at sinceMs: when an answered one goes again, zero for one that api took
	answered map[string]time.Time
}

// The log a walk for this device's own removals reads.
type sidecarOwnRemovesAuthority interface {
	ownRemovesSince(signerId Id, sinceMs int64) []*sidecarPendingRemove
}

// The removals at api that signerId signed, that took effect and that the log dates sinceMs or later, in entry order.
func (self *ConfigAuthority) ownRemovesSince(signerId Id, sinceMs int64) []*sidecarPendingRemove {
	self.client.followLock.Lock()
	defer self.client.followLock.Unlock()
	log := self.client.configLog.Load()
	if log == nil {
		return nil
	}
	removes := []*sidecarPendingRemove{}
	for _, kept := range log.kept {
		statement := kept.statement
		if statement == nil || statement.signed == nil || kept.entry.GetTimeMs() < sinceMs ||
			!bytes.Equal(statement.signed.GetSignerId(), signerId.Bytes()) || !sidecarRemovesAtApi(statement.signedType, statement.bodyBytes) {
			continue
		}
		signed, err := proto.Marshal(statement.signed)
		if err != nil {
			continue
		}
		removes = append(removes, &sidecarPendingRemove{id: hex.EncodeToString(statement.id[:]), signed: signed})
	}
	return removes
}

// Takes what api said of a restore, 0 for nothing, and sends this device's removals since then again, one round at a time.
// It doesn't wait for them.
func (self *Sidecar) noteRestoredSince(sinceMs int64) {
	if sinceMs <= 0 || self.ctx == nil || !self.removesAtApi() {
		return
	}
	again := &self.removesAgain
	start := func() bool {
		again.stateLock.Lock()
		defer again.stateLock.Unlock()
		if again.sinceMs != sinceMs {
			again.sinceMs = sinceMs
			again.answered = map[string]time.Time{}
		}
		if again.running {
			return false
		}
		again.running = true
		return true
	}()
	if !start {
		return
	}
	go func() {
		defer func() {
			again.stateLock.Lock()
			defer again.stateLock.Unlock()
			again.running = false
		}()
		if err := self.removeAgainSince(self.ctx, sinceMs); err != nil && self.ctx.Err() == nil {
			self.log.Infof("[identity]the removals since a restore go again at the next look: %s", err)
		}
	}()
}

// One round: every removal since sinceMs that api hasn't answered in this run, or that it refused a while ago.
func (self *Sidecar) removeAgainSince(ctx context.Context, sinceMs int64) error {
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	authority, ok := self.authority().(sidecarOwnRemovesAuthority)
	if !ok {
		return ErrSidecarActNoAuthority
	}
	again := &self.removesAgain
	removes := []*sidecarPendingRemove{}
	for _, remove := range authority.ownRemovesSince(identity.SidecarId, sinceMs-sidecarRemoveAgainMargin.Milliseconds()) {
		waits := func() bool {
			again.stateLock.Lock()
			defer again.stateLock.Unlock()
			at, answered := again.answered[remove.id]
			return again.sinceMs != sinceMs || answered && (at.IsZero() || self.clock.Now().Before(at))
		}()
		if waits {
			continue
		}
		// kept first, so that a kill or an api that is away leaves it to the retry loop
		if err := self.keepPendingRemove(remove); err != nil {
			return err
		}
		removes = append(removes, remove)
	}
	if len(removes) == 0 {
		return nil
	}
	self.log.Infof("[identity]api was restored: %d removals go to it again", len(removes))
	self.postRemovesAtApi(ctx, removes)
	again.stateLock.Lock()
	defer again.stateLock.Unlock()
	if again.sinceMs != sinceMs {
		return nil
	}
	for _, remove := range removes {
		if !remove.answered {
			continue
		}
		at := time.Time{}
		if remove.refusal != nil {
			at = self.clock.Now().Add(sidecarRemoveAgainRetryTimeout)
		}
		again.answered[remove.id] = at
	}
	return nil
}
