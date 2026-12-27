package sidecar

// When a device judges a bridge rule's approval: at its entry, or once the rule's key arrives.

import (
	"slices"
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

	judged := make(chan struct{}, 1)
	defer client.AddBridgeJudgedCallback(func() { judged <- struct{}{} })()
	keys.take(testConfigSealKey(2))
	testAwait(t, judged, "the judging of the rule whose key the keychain took")
	if kind := kindAt(waiting.Pin.GetVersion()); kind != BridgeBodyStanding {
		t.Fatalf("the rule whose key the keychain took is judged %v", kind)
	}
}

// A rule judged once its key arrives, which no entry tells of, is judged in the state the bridges read as well, at the
// pin that state had, and whoever listens hears of it once it is there; one that stopped listening hears nothing.
func TestTheKeptStateHoldsARuleJudgedWhenItsKeyArrives(t *testing.T) {
	world := newTestConfigClientWorld(t)
	_, laptop, _ := testBridgeCast(world.net)
	route := world.net.bridgeRouteAt(laptop, testBridgeRuleId("waiting"), testBridgeSubnet(testBridgePrefix(10, 2, 0, 0, 16), "b"), 2)
	n := world.net.mustPost(laptop, bridge.SignedType_SIGNED_BRIDGE_ROUTE, route).Pin.GetVersion()
	world.publish()
	keys := &testConfigHeldKeys{keys: []*EvsRepoKey{testConfigSealKey(1)}, taken: make(chan struct{})}
	client := world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Joiner, args.HeldRepoKey = keys, keys.held
	})
	world.caughtUp(client)
	// whether the kept state stands at the rule's entry with the rule judged kind
	judged := func(kind BridgeBodyVerdictKind) bool {
		state := client.KeptState()
		return state.Pin().GetVersion() == n && slices.ContainsFunc(state.Bridge().Statements(), func(statement *BridgeLogStatement) bool {
			return statement.N == n && statement.Approval != nil && statement.Approval.Kind == kind
		})
	}
	if !judged(BridgeBodyUnopened) {
		t.Fatalf("before its key the rule at %d is judged, or not kept", n)
	}

	stopped := false
	client.AddBridgeJudgedCallback(func() { stopped = true })()
	heard := make(chan bool, 1)
	defer client.AddBridgeJudgedCallback(func() { heard <- judged(BridgeBodyStanding) })()
	keys.take(testConfigSealKey(2))
	select {
	case standing := <-heard:
		if !standing || stopped {
			t.Errorf("the kept state holds the rule's verdict as it is told of: %v; a listener that stopped heard: %v", standing, stopped)
		}
	case <-time.After(testScaled(time.Minute)):
		t.Fatalf("nobody heard that the rule at %d was judged; the kept state holds its verdict: %v", n, judged(BridgeBodyStanding))
	}
}
