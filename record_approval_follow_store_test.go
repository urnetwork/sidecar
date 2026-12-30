//go:build !ios_extension && !sidecar_http

// When an app looks at its approvals again as its device's store changes (record_approval_follow.go).

package sidecar

import (
	"context"
	"testing"
)

// The app of a device that joins a store may look while the store still takes over, its admission already read from the
// log, so no entry would have it look again before ApprovalPhoneResyncInterval: the end of the change does.
func TestPhoneLooksAgainOnceItsStoreTookOver(t *testing.T) {
	local := newTestSidecar(t)
	looks := make(chan struct{}, 8)
	pending := memberReplicaJoinPending
	memberReplicaJoinPending = func(sidecar *Sidecar) bool {
		if sidecar != local {
			return pending != nil && pending(sidecar)
		}
		looks <- struct{}{}
		return true
	}
	defer func() { memberReplicaJoinPending = pending }()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		local.followApprovalNotices(ctx, &MemberReplica{ctx: ctx, running: local}, &ConfigClient{callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()})
	}()
	defer func() {
		cancel()
		<-done
	}()
	testAwait(t, looks, "the app's first look")
	for range 2 {
		local.memberReplicaChanged()
		testAwait(t, looks, "a look once the replica changed")
	}
}
