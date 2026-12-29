//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// Owner decision 1461 for the filings a later one takes back, through §16.6's own gate and the real filer
// (record_effect_bridge_test.go's world): an egress change, a route, a port map and a forward. Each is set, taken back
// and set again, which asks and takes effect, while a second waiter gets the first one's answer. The filer reads the
// log through a follower that shows an entry only when the test says so (testStandingLagConfig), so the seconds in which
// this device alone knows what it filed are tried as well as the time after.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One filing a person's approval sets, as its caller asks for it: do answers *ApprovalPendingError where it waits.
type testStandingFiling struct {
	name   string
	do     func() error
	before []Id
}

// The filing asks, with nothing posted, for a request it was never answered under.
func (self *testBridgeEffectWorld) asks(filing *testStandingFiling) *StoredApprovalRequest {
	self.t.Helper()
	posts := self.api.postCount()
	err := filing.do()
	pending := (*ApprovalPendingError)(nil)
	if !errors.As(err, &pending) {
		self.t.Fatalf("%s, time %d, did not ask: %v", filing.name, len(filing.before)+1, err)
	}
	if slices.Contains(filing.before, pending.ApprovalId) || self.api.postCount() != posts {
		self.t.Fatalf("%s, time %d, waits for %s after %v, %d posts", filing.name, len(filing.before)+1, pending.ApprovalId, filing.before, self.api.postCount()-posts)
	}
	filing.before = append(filing.before, pending.ApprovalId)
	return self.pendingRequest(&DaemonBridgeFilingReply{ApprovalPendingId: &pending.ApprovalId}, nil)
}

// The filing answers with nothing asked and nothing posted.
func (self *testBridgeEffectWorld) stands(filing *testStandingFiling) {
	self.t.Helper()
	posts, filed := self.api.postCount(), self.approvals.filedCount()
	if err := filing.do(); err != nil || self.api.postCount() != posts || self.approvals.filedCount() != filed {
		self.t.Fatalf("%s, which stands, asked again: %v, %d posts, %d requests", filing.name, err, self.api.postCount()-posts, self.approvals.filedCount()-filed)
	}
}

// The filing asks, posts once approved, and answers a second waiter while the log does not show it yet.
func (self *testBridgeEffectWorld) asksAndStands(filing *testStandingFiling) {
	self.t.Helper()
	request := self.asks(filing)
	self.approve(request)
	posts := self.api.postCount()
	if err := filing.do(); err != nil || self.api.postCount() == posts {
		self.t.Fatalf("%s approved: %v, %d posts", filing.name, err, self.api.postCount()-posts)
	}
	self.stands(filing)
}

// A world whose filer reads the log through a follower the test catches up, and whose device knows its network, as every
// enrolled one does: without it nothing the device filed is noted as landed.
func newTestBridgeStandsWorld(t *testing.T) (*testBridgeEffectWorld, *testStandingLagConfig) {
	t.Helper()
	world := newTestBridgeEffectWorld(t)
	networkId := world.net.networkId
	world.sidecar.stateLock.Lock()
	world.sidecar.networkId = &networkId
	world.sidecar.stateLock.Unlock()
	lag := newTestStandingLagConfig(world.net)
	world.filer.args.Config = lag
	return world, lag
}

// A person's egress change of this host to mode, its exits given for exits alone.
func (self *testBridgeEffectWorld) egressTo(mode bridge.BridgeEgressMode, exitSidecarIds ...Id) *testStandingFiling {
	return &testStandingFiling{name: fmt.Sprintf("egress %s %v", mode, exitSidecarIds), do: func() error {
		_, err := self.filer.SetEgress(self.t.Context(), self.confirmed(), &BridgeEgressRequest{Subject: self.hostId, Mode: mode, ExitSidecarIds: exitSidecarIds})
		return err
	}}
}

// The mode the net's ledger holds this host at: auto for no spec.
func (self *testBridgeEffectWorld) egressMode() bridge.BridgeEgressMode {
	for _, spec := range self.ledger().Egress() {
		if spec.Subject == self.hostId {
			return spec.Mode
		}
	}
	return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
}

const (
	testEgressAuto  = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
	testEgressNone  = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	testEgressExits = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
)

// None, auto, exits, and round again: each asks each time and is in force once approved, whether the log shows what
// was filed at once or shows none of it all along.
func TestAnEgressChangeSetBackAndSetAgainIsFiledEachTime(t *testing.T) {
	for _, shown := range []bool{true, false} {
		func() {
			t.Log(fmt.Sprintf("the log shows it %t", shown))
			world, lag := newTestBridgeStandsWorld(t)
			none, auto, exits := world.egressTo(testEgressNone), world.egressTo(testEgressAuto), world.egressTo(testEgressExits, world.laptop.sidecarId)
			for _, step := range []struct {
				filing *testStandingFiling
				mode   bridge.BridgeEgressMode
			}{
				{filing: none, mode: testEgressNone}, {filing: auto, mode: testEgressAuto}, {filing: none, mode: testEgressNone}, {filing: exits, mode: testEgressExits},
				{filing: auto, mode: testEgressAuto}, {filing: exits, mode: testEgressExits}, {filing: none, mode: testEgressNone}, {filing: auto, mode: testEgressAuto},
			} {
				world.asksAndStands(step.filing)
				if mode := world.egressMode(); mode != step.mode {
					t.Fatalf("%s approved, and the log holds %s", step.filing.name, mode)
				}
				if shown {
					lag.catchUp()
					world.stands(step.filing)
				}
			}
			if filings := len(world.egressFilings()); filings != 8 {
				t.Fatalf("the log took %d egress changes", filings)
			}
		}()
	}
}

// Two callers of one approved change at once: one statement, no second request, and both told done.
func TestTwoCallersOfOneEgressChangeFileOne(t *testing.T) {
	world, _ := newTestBridgeStandsWorld(t)
	none := world.egressTo(testEgressNone)
	world.approve(world.asks(none))
	filed := world.approvals.filedCount()
	errs := make([]error, 2)
	var calls sync.WaitGroup
	for index := range errs {
		calls.Add(1)
		go func() {
			defer calls.Done()
			errs[index] = none.do()
		}()
	}
	calls.Wait()
	if err := errors.Join(errs...); err != nil || len(world.egressFilings()) != 1 || world.approvals.filedCount() != filed {
		t.Fatalf("%v, %d changes filed, %d requests", err, len(world.egressFilings()), world.approvals.filedCount()-filed)
	}
}

// Another of the person's devices takes the change back: from when the log shows it here, the same change asks.
func TestAnEgressChangeAnotherDeviceTookBackAsks(t *testing.T) {
	world, lag := newTestBridgeStandsWorld(t)
	none := world.egressTo(testEgressNone)
	world.asksAndStands(none)
	lag.catchUp()
	world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_BRIDGE_EGRESS, world.net.bridgeEgress(world.hostId, testEgressAuto, nil))
	lag.catchUp()
	world.asksAndStands(none)
	if mode := world.egressMode(); mode != testEgressNone {
		t.Fatalf("the log holds %s", mode)
	}
}

// This device's own way back whose post got no answer, landed or lost on the way: nobody knows which, so the change it
// takes back asks, before the log shows anything and after.
func TestAnEgressChangeWhoseWayBackGotNoAnswerAsks(t *testing.T) {
	for _, answer := range []string{"lost", "dropped"} {
		func() {
			t.Log(answer)
			world, lag := newTestBridgeStandsWorld(t)
			none, auto := world.egressTo(testEgressNone), world.egressTo(testEgressAuto)
			world.asksAndStands(none)
			lag.catchUp()
			world.approve(world.asks(auto))
			world.api.stateLock.Lock()
			world.api.answers = []string{answer}
			world.api.stateLock.Unlock()
			if err := auto.do(); err == nil {
				t.Fatal("a change with no answer was done")
			}
			request := world.asks(none)
			lag.catchUp()
			err := none.do()
			if pending := (*ApprovalPendingError)(nil); !errors.As(err, &pending) || pending.ApprovalId != request.ApprovalId() {
				t.Fatalf("asked again once the log was read: %v", err)
			}
		}()
	}
}

// A follower that can say whether it read the log to its end since it started, as ConfigClient does.
type testFollowedLagConfig struct {
	*testStandingLagConfig
	err   error
	count int
}

func (self *testFollowedLagConfig) Followed(ctx context.Context) error {
	self.count += 1
	if self.err == nil {
		self.catchUp()
	}
	return self.err
}

// After a restart nothing remembers what the last process posted, and the state kept may be from before it. The log is
// read to its end first: what stands answers, what was taken back asks, and a log that cannot be read asks.
func TestAnEgressChangeAfterARestartReadsTheLogFirst(t *testing.T) {
	restart := func(world *testBridgeEffectWorld, config BridgeFilerConfig) {
		world.sidecar.landed.stateLock.Lock()
		world.sidecar.landed.statements = nil
		world.sidecar.landed.stateLock.Unlock()
		world.open()
		world.filer.args.Config = config
	}
	func() {
		t.Log("it stands")
		world, lag := newTestBridgeStandsWorld(t)
		none := world.egressTo(testEgressNone)
		world.asksAndStands(none)
		followed := &testFollowedLagConfig{testStandingLagConfig: lag}
		restart(world, followed)
		world.stands(none)
		if followed.count == 0 {
			t.Fatal("the kept state was taken for the whole log")
		}
	}()
	func() {
		t.Log("it was taken back")
		world, lag := newTestBridgeStandsWorld(t)
		none, auto := world.egressTo(testEgressNone), world.egressTo(testEgressAuto)
		world.asksAndStands(none)
		lag.catchUp()
		world.asksAndStands(auto)
		restart(world, &testFollowedLagConfig{testStandingLagConfig: lag})
		world.asks(none)
	}()
	func() {
		t.Log("the log cannot be read")
		world, lag := newTestBridgeStandsWorld(t)
		none := world.egressTo(testEgressNone)
		world.asksAndStands(none)
		lag.catchUp()
		restart(world, &testFollowedLagConfig{testStandingLagConfig: lag, err: errors.New("no route to the log")})
		world.asks(none)
	}()
}

// A route, this device offered as an exit, and a port map: closed and exposed again, each asks and files a rule of its
// own that is active, also while the log still shows the closed one in force.
func TestAnExposureClosedAndExposedAgainIsFiledEachTime(t *testing.T) {
	for name, params := range map[string]*DaemonBridgeExposeParams{
		"a route": {Prefixes: []string{"192.168.7.0/24"}},
		"an exit": {Exit: true},
		"a port":  {Port: 8443, TargetPort: 443, Target: "192.168.9.20"},
	} {
		for _, shown := range []bool{true, false} {
			func() {
				t.Log(fmt.Sprintf("%s, the log shows its end %t", name, shown))
				world, lag := newTestBridgeStandsWorld(t)
				ruleId := ""
				exposure := &testStandingFiling{name: name, do: func() error {
					reply, err := world.expose(params)
					if err != nil {
						return err
					}
					if reply.ApprovalPendingId != nil {
						return &ApprovalPendingError{ApprovalId: *reply.ApprovalPendingId}
					}
					ruleId = reply.RuleId
					return nil
				}}
				rules := []string{}
				for range 3 {
					request := world.asks(exposure)
					// the person took their time, and the log came in meanwhile
					lag.catchUp()
					world.approve(request)
					if err := exposure.do(); err != nil {
						t.Fatal(err)
					}
					id, err := hex.DecodeString(ruleId)
					if err != nil || slices.Contains(rules, ruleId) {
						t.Fatalf("rule %s after %v: %v", ruleId, rules, err)
					}
					rules = append(rules, ruleId)
					if rule := world.ledger().Rule(id); rule == nil || !rule.Active() {
						t.Fatalf("the approved rule: %+v", rule)
					}
					world.stands(exposure)
					lag.catchUp()
					world.stands(exposure)
					if ruleId != rules[len(rules)-1] {
						t.Fatalf("a second waiter was told of rule %s", ruleId)
					}
					if _, err := world.filer.Close(t.Context(), world.mcp(), id, true); err != nil {
						t.Fatal(err)
					}
					if rule := world.ledger().Rule(id); rule != nil && rule.Active() {
						t.Fatal("the closed rule is active")
					}
					if shown {
						lag.catchUp()
					}
				}
			}()
		}
	}
}

// A forward closed a moment ago, its revocation not in the log yet: the same forward asks, before the log shows the
// end and after, for one and the same request.
func TestAForwardClosedAMomentAgoAsks(t *testing.T) {
	world, lag := newTestBridgeStandsWorld(t)
	world.net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	grantId := []byte(nil)
	forward := &testStandingFiling{name: "the forward", do: func() error {
		filing, err := world.filer.Forward(t.Context(), world.mcp(),
			&BridgeForwardRequest{Target: world.laptop.sidecarId, Protocol: bridgeProtocolUdp, Port: 5353, LocalPort: 10053, Lifetime: 15 * time.Minute})
		if err == nil {
			grantId = filing.GrantId
		}
		return err
	}}
	world.approve(world.asks(forward))
	world.clock.advance(30 * time.Second)
	world.net.tickAt(world.clock.Now().UnixMilli())
	if err := forward.do(); err != nil {
		t.Fatal(err)
	}
	world.install()
	granted := bytes.Clone(grantId)
	world.stands(forward)
	if !bytes.Equal(grantId, granted) {
		t.Fatalf("a second waiter was told of grant %x", grantId)
	}
	if _, err := world.filer.Close(t.Context(), world.confirmed(), granted, false); err != nil {
		t.Fatal(err)
	}
	request := world.asks(forward)
	lag.catchUp()
	world.install()
	err := forward.do()
	if pending := (*ApprovalPendingError)(nil); !errors.As(err, &pending) {
		t.Fatalf("a closed forward, asked once the log showed its end: %v", err)
	} else if pending.ApprovalId != request.ApprovalId() {
		t.Fatalf("one forward waits for two requests, %s and %s", request.ApprovalId(), pending.ApprovalId)
	}
}

// An approved request for a port is presented again without the person where, and only where, a person's confirmed act
// asked for it on this device in exactly those bytes: a program's request, another port, end or action is none. Presented
// so, it files its one grant.
func TestAPersonsApprovedPortRequestIsPresentedAgain(t *testing.T) {
	world, _ := newTestBridgeStandsWorld(t)
	world.net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	until := world.clock.Now().Add(time.Hour)
	forwardOf := func(origin *BridgeFileOrigin, request *BridgeForwardRequest) *testStandingFiling {
		return &testStandingFiling{name: "the port", do: func() error {
			_, err := world.filer.Forward(t.Context(), origin, request)
			return err
		}}
	}
	port := &BridgeForwardRequest{Target: world.laptop.sidecarId, Protocol: bridgeProtocolTcp, Port: 5432, ExpiresAt: until}
	person := world.asks(forwardOf(world.confirmed(), port))
	program := world.asks(forwardOf(world.mcp(), &BridgeForwardRequest{Target: port.Target, Protocol: port.Protocol, Port: 5433, ExpiresAt: until}))
	for _, c := range []struct {
		name    string
		origin  *BridgeFileOrigin
		request BridgeForwardRequest
		filed   *StoredApprovalRequest
		want    bool
	}{
		{name: "the person's", origin: world.confirmed(), request: *port, filed: person, want: true},
		{name: "as a program's", origin: world.mcp(), request: *port, filed: person},
		{name: "another port", origin: world.confirmed(), request: BridgeForwardRequest{Target: port.Target, Protocol: port.Protocol, Port: 22, ExpiresAt: until}, filed: person},
		{name: "a later end", origin: world.confirmed(), request: BridgeForwardRequest{Target: port.Target, Protocol: port.Protocol, Port: 5432, ExpiresAt: until.Add(time.Hour)}, filed: person},
		{name: "another action's bytes", origin: world.confirmed(), request: *port, filed: program},
		{name: "a program's request as the person's", origin: world.confirmed(),
			request: BridgeForwardRequest{Target: port.Target, Protocol: port.Protocol, Port: 5433, ExpiresAt: until}, filed: program},
	} {
		if asked, err := world.filer.askedForward(c.origin, &c.request, c.filed.Action); err != nil || asked != c.want {
			t.Errorf("%s: %v, %v", c.name, asked, err)
		}
	}
	// presented before the answer it waits as it did, and files nothing
	posts := world.api.postCount()
	if _, err := world.filer.presentForward(t.Context(), world.confirmed(), port, person.Action); !errors.As(err, new(*ApprovalPendingError)) || world.api.postCount() != posts {
		t.Fatalf("presented before its answer: %v, %d posts", err, world.api.postCount()-posts)
	}
	world.approve(person)
	filing, err := world.filer.presentForward(t.Context(), world.confirmed(), port, person.Action)
	if err != nil || len(filing.GrantId) == 0 || world.api.postCount() != posts+1 {
		t.Fatalf("presented once approved: %+v, %v, %d posts", filing, err, world.api.postCount()-posts)
	}
	if want := AclGrantId(person.ApprovalId(), person.Action.PayloadSha256()); !bytes.Equal(filing.GrantId, want[:]) {
		t.Errorf("the grant %x, want the request's %x", filing.GrantId, want)
	}
}
