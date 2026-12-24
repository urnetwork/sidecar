//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gate of a held store: it holds version, and loads to loads at the next time it is asked, unless it can't.
type testFollowedStates struct {
	version   uint64
	loads     uint64
	stuck     bool
	asked     int
	callbacks []AclGateInstallFunction
}

func (self *testFollowedStates) State(networkId Id) (*AclGateSnapshot, AclGateStatus) {
	return &AclGateSnapshot{Pin: &bridge.AuthPin{Version: self.version}}, AclGateLoaded
}

func (self *testFollowedStates) Changed(networkId Id) {
	self.asked += 1
	if self.stuck {
		return
	}
	self.version = self.loads
	for _, callback := range self.callbacks {
		callback(networkId, nil)
	}
}

func (self *testFollowedStates) AddInstallCallback(callback AclGateInstallFunction) (remove func()) {
	self.callbacks = append(self.callbacks, callback)
	return func() { self.callbacks = nil }
}

// An append's answer waits for the store's own gate, and never for good: a gate that can't load, a caller that has gone
// and a store that closes each end the wait.
func TestAHeldStoresAppendWaitsForItsGateAndNotForGood(t *testing.T) {
	networkId := NewId()
	follow := func(ctx context.Context, source AclContractStateSource, timeout time.Duration) bool {
		states := &storageServiceStates{}
		if source != nil {
			states.source.Store(&source)
		}
		return states.follow(ctx, networkId, 7, RealClock{}, timeout)
	}
	loading := &testFollowedStates{version: 6, loads: 7}
	if !follow(t.Context(), loading, time.Minute) || loading.asked != 1 || loading.callbacks != nil {
		t.Fatalf("a gate one entry behind: %+v", loading)
	}
	stuck := &testFollowedStates{version: 6, stuck: true}
	if follow(t.Context(), stuck, 10*time.Millisecond) || stuck.asked != 1 {
		t.Fatalf("a gate that can't load: %+v", stuck)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if follow(gone, stuck, time.Hour) {
		t.Fatal("a caller that has gone found the entry in a gate that can't load")
	}
	if !follow(t.Context(), nil, time.Hour) {
		t.Fatal("a store with no engines yet waited")
	}
}
