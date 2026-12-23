package sidecar

import (
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device's keychain as its follower reads it: the config keys it holds, and the signal of the next one.
type testConfigHeldKeys struct {
	stateLock sync.Mutex
	keys      []*EvsRepoKey
	taken     chan struct{}
}

// See GkmConfigJoiner.
func (self *testConfigHeldKeys) RepoKeyHeld(repoId Id) (bool, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.keys), self.taken
}

// See GkmConfigJoiner.
func (self *testConfigHeldKeys) AuthUnconfirmed(state GkmAuthView, configRepoId Id) {}

// See ConfigClientArgs.HeldRepoKey.
func (self *testConfigHeldKeys) held(repoId Id, generation uint64) *EvsRepoKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return testConfigSealKeyAt(self.keys...)(generation)
}

// The keychain takes key.
func (self *testConfigHeldKeys) take(key *EvsRepoKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keys = append(self.keys, key)
	close(self.taken)
	self.taken = make(chan struct{})
}

// A device judges the approval of a bridge rule as its entry lands, with the config key it holds, and a rule whose key
// arrives after it as soon as the keychain takes that key, with no new entry in the log (DESIGN-DETAILS 12.2.3).
func TestConfigClientJudgesABridgeRuleWhenItsKeyArrives(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := newTestBridgeLedgerNetOver(t, world.net)
	_, laptop, desktop := testBridgeCast(net.testConfigNet)
	route := bridge.SignedType_SIGNED_BRIDGE_ROUTE
	opened := net.mustPost(laptop, route, net.bridgeRoute(laptop, testBridgeRuleId("opened"), testBridgeSubnet(testBridgePrefix(10, 1, 0, 0, 16), "a")))
	waiting := net.mustPost(desktop, route, net.bridgeRouteAt(desktop, testBridgeRuleId("waiting"), testBridgeSubnet(testBridgePrefix(10, 2, 0, 0, 16), "b"), 2))
	world.publish()

	keys := &testConfigHeldKeys{keys: []*EvsRepoKey{testConfigSealKey(1)}, taken: make(chan struct{})}
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Joiner, args.HeldRepoKey = keys, keys.held
	})
	world.caughtUp(client)
	kindAt := func(n uint64) BridgeBodyVerdictKind {
		verdict := testBridgeVerdictAt(client.configLog.Load(), n)
		if verdict == nil {
			t.Fatalf("the rule at %d has no verdict", n)
		}
		return verdict.Kind
	}
	if kind := kindAt(opened.Pin.GetVersion()); kind != BridgeBodyStanding {
		t.Fatalf("the rule whose key is held is judged %v", kind)
	}
	if kind := kindAt(waiting.Pin.GetVersion()); kind != BridgeBodyUnopened {
		t.Fatalf("the rule whose key is missing is judged %v", kind)
	}

	keys.take(testConfigSealKey(2))
	for deadline := time.Now().Add(testScaled(30 * time.Second)); kindAt(waiting.Pin.GetVersion()) != BridgeBodyStanding; time.Sleep(time.Millisecond) {
		if deadline.Before(time.Now()) {
			t.Fatal("the rule still waits for the key that the keychain took")
		}
	}
}
