//go:build !ios_extension && !sidecar_http && !js

// The model rule a read goes by, between a network's statement and the policy this device compiles from it.
package sidecar

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Time that stands still until it is waited on: each wait calls waited, then has passed.
type testReadRuleClock struct {
	RealClock
	now    time.Time
	waited func()
}

func (self *testReadRuleClock) Now() time.Time {
	return self.now
}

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

// A launch reviewed between any member's statement and the policy compiled from it is judged by that policy, once it is
// there, and not refused for the moment between (ENC-4). What the policy says of it stands.
func TestEnclaveLaunchIsJudgedByTheHeadsPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	clock := &testReadRuleClock{now: testAttestNow}
	fixture.core.clock = clock
	installedAtRead := []bool{}
	launch := &EnclaveLauncher{device: fixture.core, state: func() (*ConfigState, error) {
		installedAtRead = append(installedAtRead, !fixture.core.computePolicyInstalling())
		return fixture.core.ConfigFollower().Client().State(), nil
	}}
	entry := fixture.extend(`{"services":["alpha"]}`)
	fixture.apply(fixture.member, entry)
	fixture.apply(fixture.admission, entry)
	waits := 0
	clock.waited = func() {
		waits += 1
		if waits == 2 {
			fixture.compileACL()
		}
	}
	// the synthetic network has no enclaves, so its policy refuses this one, and says so again once nothing is on its way
	err := launch.settledCathedralPolicy(t.Context(), &EnclaveLaunchReview{Provider: EnclaveProviderCathedral, Incarnation: 1, Shape: "cpu-1"})
	if !errors.Is(err, ErrSidecarGateDenied) || waits != 2 || !slices.Equal(installedAtRead, []bool{false, false, true, true}) {
		t.Fatalf("the launch was judged %v with the policy installed at %v, after %d waits", err, installedAtRead, waits)
	}
}
