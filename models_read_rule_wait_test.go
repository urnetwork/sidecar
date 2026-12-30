//go:build !ios_extension && !sidecar_http && !js

// The model rule a read goes by, between a network's statement and the policy this device compiles from it.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Time that stands still until it is waited on: each wait calls waited, then has passed.
type testReadRuleClock struct {
	RealClock
	now    time.Time
	waited func()
}

// The time the waits left it at.
func (self *testReadRuleClock) Now() time.Time {
	return self.now
}

// Moves the time by timeout, runs what the test set, and is over.
func (self *testReadRuleClock) After(timeout time.Duration) <-chan time.Time {
	self.now = self.now.Add(timeout)
	if self.waited != nil {
		self.waited()
	}
	passed := make(chan time.Time, 1)
	passed <- self.now
	return passed
}

// A read between a statement and the policy compiled from it waits for that policy (TEAM-6, whose agent asks how its
// request stands as the approval lands). One that never comes, and a device without any, are refused.
func TestMcpModelReadRuleWaitsForTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	clock := &testReadRuleClock{now: testAttestNow}
	fixture.core.clock = clock
	settings := DefaultModelsKeySettings()
	read := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	rule := func() (ComputeModelRule, error) {
		return fixture.core.settledMcpReadRule(t.Context(), fixture.core.Identity(), read, settings)
	}
	if got, err := rule(); got != "" || err != nil {
		t.Fatalf("the settled policy: %q, %v", got, err)
	}

	advance := func(connect string) {
		entry := fixture.extend(connect)
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
	}
	advance(`{"services":["alpha"]}`)
	if _, err := fixture.core.ComputePolicy(); !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("the fixture's head is not ahead of its policy: %v", err)
	}
	waits := 0
	clock.waited = func() {
		waits += 1
		if waits == 2 {
			fixture.compileACL()
		}
	}
	if got, err := rule(); got != "" || err != nil || waits != 2 {
		t.Fatalf("while the policy was installed: %q, %v after %d waits", got, err, waits)
	}

	advance(`{"services":["zeta"]}`)
	clock.waited = nil
	began := clock.now
	if _, err := rule(); !errors.Is(err, ErrHarnessConfigUnavailable) || clock.now.Sub(began) != settings.ReadRuleMovedTimeout {
		t.Fatalf("a policy that never came: %v after %s", err, clock.now.Sub(began))
	}
	clock.waited = func() { t.Fatal("a device without a policy waited for one") }
	fixture.replica.follower.aclEngine = nil
	if _, err := rule(); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("a device without a policy: %v", err)
	}
}

// The install ends the wait by itself, on a clock that nobody moves.
func TestMcpModelReadRuleHearsTheInstall(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	clock := newHarnessTestClock()
	clock.now = testAttestNow
	fixture.core.clock = clock
	entry := fixture.extend(`{"services":["alpha"]}`)
	fixture.apply(fixture.member, entry)
	fixture.apply(fixture.admission, entry)
	if !fixture.core.computePolicyInstalling() {
		t.Fatal("the fixture's head is not ahead of its policy")
	}
	answered, waits := make(chan error, 1), clock.armed
	go func() {
		_, err := fixture.core.settledMcpReadRule(t.Context(), fixture.core.Identity(), &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}, nil)
		answered <- err
	}()
	select {
	case <-waits:
	case err := <-answered:
		t.Fatalf("the read didn't wait for the policy: %v", err)
	}
	fixture.compileACL()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatalf("once the policy was installed: %v", err)
		}
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the read stands still though its policy is installed")
	}
}

// A model call made between a statement and the policy compiled from it is judged by that policy, and not refused for
// the moment between (MODEL-9, whose terminal asks as another device's sign-in lands). It fails closed where the policy
// never comes, and a device without any is refused at once.
func TestModelCallWaitsForTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	clock := &testReadRuleClock{now: testAttestNow}
	fixture.core.clock = clock
	source := &sidecarComputeBlockSource{sidecar: fixture.core}
	advance := func(connect string) {
		entry := fixture.extend(connect)
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
	}
	advance(`{"services":["alpha"]}`)
	if _, err := fixture.core.ComputePolicy(); !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("the fixture's head is not ahead of its policy: %v", err)
	}
	waits := 0
	clock.waited = func() {
		waits += 1
		if waits == 2 {
			fixture.compileACL()
		}
	}
	if models, err := source.ComputeNetworkModels(t.Context()); models == nil || err != nil || waits != 2 {
		t.Fatalf("while the policy was installed: %v, %v after %d waits", models, err, waits)
	}

	advance(`{"services":["zeta"]}`)
	clock.waited = nil
	began := clock.now
	if models, err := source.ComputeNetworkModels(t.Context()); models != nil || !errors.Is(err, ErrComputePolicyUnread) ||
		clock.now.Sub(began) != DefaultModelsKeySettings().ReadRuleMovedTimeout {
		t.Fatalf("a policy that never came: %v, %v after %s", models, err, clock.now.Sub(began))
	}
	clock.waited = func() { t.Fatal("a device without a policy waited for one") }
	fixture.replica.follower.aclEngine = nil
	if models, err := source.ComputeNetworkModels(t.Context()); models != nil || !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("a device without a policy: %v, %v", models, err)
	}
}

// The calendar goes by the network's rules too: a person who checks a link's password, or an agent that reads the
// calendar, as another device's statement lands is not told that the provider did not answer (TOOL-3). It fails closed
// where the policy never comes, and a device without any is refused at once.
func TestCalendarWaitsForTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	clock := &testReadRuleClock{now: testAttestNow}
	fixture.core.clock = clock
	transport, err := newSidecarCalendarTransport(fixture.core)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := newSidecarCalendarTools(fixture.core)
	if err != nil {
		t.Fatal(err)
	}
	advance := func(connect string) {
		entry := fixture.extend(connect)
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
	}
	for _, test := range []struct {
		name           string
		before, behind string
		ask            func() error
	}{
		{name: "a call's session", before: `{"services":["alpha"]}`, behind: `{"services":["zeta"]}`, ask: func() error {
			_, err := transport.policy(t.Context())
			return err
		}},
		{name: "an agent's tool", before: `{"services":["beta"]}`, behind: `{"services":["eta"]}`, ask: func() error {
			return tools.enabled(t.Context())
		}},
	} {
		advance(test.before)
		if _, err := fixture.core.ComputePolicy(); !errors.Is(err, ErrComputePolicyUnread) {
			t.Fatalf("%s: the fixture's head is not ahead of its policy: %v", test.name, err)
		}
		waits := 0
		clock.waited = func() {
			waits += 1
			if waits == 2 {
				fixture.compileACL()
			}
		}
		if err := test.ask(); err != nil || waits != 2 {
			t.Fatalf("%s: while the policy was installed: %v after %d waits", test.name, err, waits)
		}

		advance(test.behind)
		clock.waited = nil
		began := clock.now
		if err := test.ask(); !errors.Is(err, ErrComputePolicyUnread) || clock.now.Sub(began) != DefaultModelsKeySettings().ReadRuleMovedTimeout {
			t.Fatalf("%s: a policy that never came: %v after %s", test.name, err, clock.now.Sub(began))
		}
		fixture.compileACL()
	}
	clock.waited = func() { t.Fatal("a device without a policy waited for one") }
	fixture.replica.follower.aclEngine = nil
	if _, err := transport.policy(t.Context()); !errors.Is(err, ErrComputePolicyUnread) {
		t.Fatalf("a device without a policy: %v", err)
	}
}

// A model call by way of an enclave is judged at both its ends, each of which installs a statement's policy at a moment of
// its own. An end asked in the moment before waits for that policy, and refuses where the policy never comes (MODEL-9).
func TestEnclaveModelRouteWaitsForTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorldOf(t, AuthFeatureComputePolicy|AuthFeatureEnclaves)
	clock := &testReadRuleClock{}
	fixture.core.clock = clock
	device, incarnation := fixture.device.sidecarId, fixture.net.incarnation("relay agents")
	statement := func(signedType bridge.SignedType, body proto.Message) {
		fixture.net.mustPost(fixture.consented, signedType, body)
		entry := fixture.net.entries[len(fixture.net.entries)-1]
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		clock.now = time.UnixMilli(fixture.member.State().TimeMs())
	}
	statement(bridge.SignedType_SIGNED_SIDECAR_ADMIT, fixture.net.enclaveAdmission(incarnation, fixture.consented.memberId, testConfigId("relay")))
	waits := 0
	clock.waited = func() {
		waits += 1
		if waits == 2 {
			fixture.compileACL()
		}
	}
	if !fixture.core.settledModelEnclavePair(t.Context(), device, incarnation.sidecarId) || waits != 2 {
		t.Fatalf("the enclave's admission was judged after %d waits, before its policy was installed", waits)
	}
	if fixture.core.settledModelEnclavePair(t.Context(), device, NewId()) ||
		fixture.core.settledModelEnclavePair(t.Context(), fixture.consented.sidecarId, incarnation.sidecarId) || waits != 2 {
		t.Fatal("a pair that does not stand, or that this device is no part of, was let through or waited for")
	}

	// opening the window of another device's exit waits as the call's route does, and this device is no exit of its own
	statement(bridge.SignedType_SIGNED_SIDECAR_ADMIT, fixture.net.enclaveAdmission(fixture.net.incarnation("more agents"), fixture.consented.memberId, testConfigId("more")))
	waits = 0
	if window, err := fixture.core.OpenModelExit(t.Context(), "sidecar:"+device.String()); window != nil || !errors.Is(err, ErrServiceEgressUnavailable) || waits != 2 {
		t.Fatalf("an exit's window was refused after %d waits, before the policy was installed: %v", waits, err)
	}

	statement(bridge.SignedType_SIGNED_SIDECAR_ADMIT, fixture.net.enclaveAdmission(fixture.net.incarnation("other agents"), fixture.consented.memberId, testConfigId("other")))
	clock.waited = nil
	began := clock.now
	if fixture.core.settledModelEnclavePair(t.Context(), device, incarnation.sidecarId) || clock.now.Sub(began) != DefaultModelsKeySettings().ReadRuleMovedTimeout {
		t.Fatalf("a policy that never came let a call through, or was waited for %s", clock.now.Sub(began))
	}
}

// The relay an enclave's agents serve asks the same of its own head: a device's call that comes in the moment before the
// policy waits there for it, and one that comes while the policy stands waits for nothing.
func TestEnclaveModelRelayWaitsForTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorldOf(t, AuthFeatureComputePolicy|AuthFeatureEnclaves)
	clock, core := &testReadRuleClock{}, fixture.core
	core.clock = clock
	admit := func(label string) testConfigDevice {
		incarnation := fixture.net.incarnation(label)
		fixture.net.mustPost(fixture.consented, bridge.SignedType_SIGNED_SIDECAR_ADMIT, fixture.net.enclaveAdmission(incarnation, fixture.consented.memberId, testConfigId(label)))
		entry := fixture.net.entries[len(fixture.net.entries)-1]
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		clock.now = time.UnixMilli(fixture.member.State().TimeMs())
		return incarnation
	}
	enclave := admit("relay")
	core.identity.SidecarId = enclave.sidecarId
	engine := NewAclEngine(enclave.sidecarId, &sidecarConfigFollowerAclStates{client: fixture.member}, nil, nil)
	fixture.replica.follower.aclEngine, fixture.acl.args.Engine = engine, engine
	fixture.compileACL()
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return &fetchEnclaveComponent{installed: &testFetchEnclaveEgress{}}, nil
		}, nil),
	}))
	dispatcher := newTestSubprotocol(t, nil).subprotocol
	core.generation = &sidecarGeneration{ctx: t.Context(), leg: &sidecarConnectGeneration{subprotocol: dispatcher}}
	if err := core.StartEnclaveModelRelay(t.Context(), enclave.sidecarId); err != nil {
		t.Fatal(err)
	}
	listener := dispatcher.streams.listeners[enclaveModelTarget]
	if listener == nil {
		t.Fatal("the relay listens for no model call")
	}
	waits := 0
	clock.waited = func() {
		waits += 1
		if waits == 2 {
			fixture.compileACL()
		}
	}
	call := func() {
		t.Helper()
		// a call that names no company is refused once its device is let through
		if err := listener.accept(t.Context(), &StreamIncoming{Target: enclaveModelTarget, Peer: &SubprotocolPeerIdentity{
			SidecarId: fixture.consented.sidecarId, Admission: &AclSidecar{},
		}}); err == nil {
			t.Fatal("a call that names no company was served")
		}
	}
	call()
	if waits != 0 {
		t.Fatalf("a call beside a policy that stands waited %d times", waits)
	}
	admit("more agents")
	call()
	if waits != 2 {
		t.Fatalf("a call was judged after %d waits, before the policy of its head was installed", waits)
	}
}

// A launch reviewed between any member's statement and the policy compiled from it is judged by that policy, once it is
// there, and not refused for the moment between (ENC-4). What the policy says of it stands. The review is judged so, and
// each step that starts the machine.
func TestEnclaveLaunchIsJudgedByTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorldOf(t, AuthFeatureComputePolicy|AuthFeatureEnclaves)
	clock := &testReadRuleClock{now: time.UnixMilli(fixture.member.State().TimeMs())}
	fixture.core.clock = clock
	sponsor := fixture.consented
	settings := newTestEnclaveStoreWorld()
	settings.authority.members[sponsor.sidecarId] = sponsor.memberId
	settings.authority.consented[sponsor.sidecarId] = true
	settings.authority.vaults[sponsor.memberId] = settings.vaultId
	store, _ := testEnclaveDirectoryStore(t, settings, sponsor.sidecarId)
	installedAtRead := []bool{}
	state := func() (*ConfigState, error) {
		installedAtRead = append(installedAtRead, !fixture.core.computePolicyInstalling())
		return fixture.core.ConfigFollower().Client().State(), nil
	}
	disclosed := func(context.Context, string, string) (*ComputeDisclosureVerdict, error) {
		return nil, errors.New("the policy let the launch through")
	}
	broker := &testEnclaveLaunch{quote: EnclaveLaunchQuote{Provider: EnclaveProviderCathedral, HourNanoUsd: 6_000_000}}
	review := &EnclaveLauncher{device: fixture.core, store: store, host: broker, state: state, check: disclosed}
	host := &EnclaveProvisioner{device: fixture.core, store: store}
	fixture.core.compute.Store(&sidecarComputeComponents{entries: append(slices.Clone(fixture.core.compute.Load().(*sidecarComputeComponents).entries), &sidecarComputeEntry{
		registration: &sidecarComputeRegistration{name: enclaveClientComponentName},
		component:    &EnclaveClient{launch: &EnclaveLauncher{device: fixture.core, store: store, host: host, state: state, check: disclosed}},
	})})
	attempt := &enclaveAttempt{host: host, review: EnclaveLaunchReview{
		NetworkId: fixture.net.networkId, MemberId: sponsor.memberId, DeviceId: sponsor.sidecarId, Provider: EnclaveProviderCathedral,
		Incarnation: 1, Shape: "cpu-1", DisclosureVersion: 2,
	}}
	for _, step := range []struct {
		name    string
		connect string
		run     func() error
	}{
		{name: "the review", connect: `{"services":["alpha"]}`, run: func() error {
			_, err := review.Plan(t.Context(), EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1"})
			return err
		}},
		{name: "the start", connect: `{"services":["zeta"]}`, run: func() error { return attempt.current(t.Context()) }},
	} {
		entry := fixture.extend(step.connect)
		fixture.apply(fixture.member, entry)
		fixture.apply(fixture.admission, entry)
		waits := 0
		clock.waited = func() {
			waits += 1
			if waits == 2 {
				fixture.compileACL()
			}
		}
		// the first read is the one of who launches. The synthetic network's policy grants no launch, so it refuses this
		// one, and says so again once nothing is on its way
		installedAtRead = installedAtRead[:0]
		err := step.run()
		if !errors.Is(err, ErrSidecarGateDenied) || waits != 2 || !slices.Equal(installedAtRead, []bool{false, false, false, true, true}) {
			t.Fatalf("%s was judged %v with the policy installed at %v, after %d waits", step.name, err, installedAtRead, waits)
		}
	}
}
