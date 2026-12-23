//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
	"time"
)

// WEB-4. An app that joins another store takes the network's log in while the join still withholds its file client, and
// no entry may follow the join's end. The end alone has the app look again and ask for its member's vault. Before, it
// looked an hour later.
func TestPhoneApprovalsLookAgainWhenAStoreJoinEnds(t *testing.T) {
	core, replica, _ := newTestConnectionStatusReplica(t, testConnectionStatusReplicaArgs{})
	clock := &evsSubscribeLoopClock{evsTestClock: &evsTestClock{}, armed: make(chan time.Duration, 1)}
	core.clock, core.settings = clock, DefaultSidecarSettings()
	replica.evs, replica.follower.client.callbacks = nil, NewCallbackList[SidecarAuthorityEntryFunction]()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		core.FollowApprovalNotices(ctx)
	}()
	for _, look := range []string{"the first look", "the look at the join's end"} {
		select {
		case wait := <-clock.armed:
			if wait != core.settings.Mcp.ApprovalPhoneResyncInterval {
				t.Errorf("%s waits %s", look, wait)
			}
		case <-ended:
			t.Fatalf("%s did not come", look)
		}
		core.memberReplicaChanged()
	}
	cancel()
	<-ended
}
