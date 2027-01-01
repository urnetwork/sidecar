// Optional timing of the fake API's two independent leave operations.
// Observe the ordinary handlers without replacing the log, its admission
// checks or the response to the caller. Keep no statements or keys.

package sidecartest

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"

	"google.golang.org/protobuf/proto"
)

// The latest completed request for a sidecar or client in this fixture.
type LeaveAttempt struct {
	Finished bool
	Accepted bool
	Canceled bool
	Duration time.Duration
}

// Writes are concurrent while a group of runs stops.
type LeaveAttempts struct {
	stateLock   sync.Mutex
	revocations map[sidecar.Id]LeaveAttempt
	removals    map[sidecar.Id]LeaveAttempt
}

// Start with no observations. A test owns one API.
func (self *FakeApi) WatchLeaves() *LeaveAttempts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leaves = &LeaveAttempts{revocations: map[sidecar.Id]LeaveAttempt{}, removals: map[sidecar.Id]LeaveAttempt{}}
	return self.leaves
}

// The log result and the API result, independently.
func (self *LeaveAttempts) Results(signerId, clientId sidecar.Id) (LeaveAttempt, LeaveAttempt) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.revocations[signerId], self.removals[clientId]
}

// Observe only a self-revocation or an explicit client removal. A
// refused request remains distinguishable from a canceled request.
func (self *FakeApi) leaveAttempt(ctx context.Context, signedBytes []byte, clientId sidecar.Id) func(bool) {
	self.stateLock.Lock()
	leaves := self.leaves
	self.stateLock.Unlock()
	if leaves == nil {
		return nil
	}
	target, key := leaves.removals, clientId
	if signedBytes != nil {
		signed := &bridge.Signed{}
		if proto.Unmarshal(signedBytes, signed) != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE) {
			return nil
		}
		signer, err := sidecar.IdFromBytes(signed.GetSignerId())
		if err != nil {
			return nil
		}
		revoke := &bridge.SidecarRevoke{}
		if proto.Unmarshal(signed.GetBody(), revoke) != nil {
			return nil
		}
		subject, err := sidecar.IdFromBytes(revoke.GetSidecarId())
		if err != nil || signer != subject {
			return nil
		}
		target, key = leaves.revocations, signer
	}
	began := time.Now()
	return func(accepted bool) {
		result := LeaveAttempt{Finished: true, Accepted: accepted, Canceled: ctx.Err() != nil, Duration: time.Since(began)}
		leaves.stateLock.Lock()
		defer leaves.stateLock.Unlock()
		target[key] = result
	}
}
