//go:build !ios_extension && !sidecar_http && !js

// The support client on a Sidecar reads its host from the attest component's store (attest_policy_support.go): a
// build from this tree pins no release key, so its store holds no policy, the source names no host, and the client's
// messages wait in its outbox. Off the js test leg, which links no Sidecar test fixture.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// A running Sidecar's support client takes its policy source from the store, which names no host with no policy.
func TestSidecarSupportReadsThePolicysSupportLine(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	client, err := sidecar.Support()
	if err != nil {
		t.Fatal(err)
	}
	source, ok := client.currentSources().Policy.(*computePolicySupportSource)
	if !ok || source.sidecar != sidecar {
		t.Fatalf("the client's policy source is %T", client.currentSources().Policy)
	}
	if _, err := source.SupportLine(); !errors.Is(err, errComputePolicySupportAbsent) {
		t.Errorf("a store with no policy: %v", err)
	}
	if _, _, err := client.hostAndToken(t.Context()); SupportRefusalOf(err) != SupportRefusalNoHost {
		t.Errorf("the client with no host: %v", err)
	}
}

// Only somebody who turns to support has this device fetch newer lists: an app's page as it opens, or a message. What
// the client reads by itself asks for nothing, and neither does anything while the release's switch is off.
func TestSupportWantsNewerPoliciesOnlyWhenTurnedTo(t *testing.T) {
	world := newTestSupportWorld(t)
	wantCount := 0
	sources := world.sources.all()
	sources.Policy = nil
	sources.WantPolicy = func() { wantCount += 1 }
	world.client.SetSources(sources)
	if state, err := world.client.State(); err != nil || state.Reason != SupportStateNoHost {
		t.Fatalf("with no line: %+v, %v", state, err)
	}
	world.client.publishState()
	world.pass()
	if wantCount != 0 {
		t.Fatalf("the client's own reads asked %d times", wantCount)
	}
	world.client.PassiveWakeView()
	if wantCount != 1 {
		t.Fatalf("a page that opened asked %d times", wantCount)
	}
	world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: "hello"})
	if wantCount != 2 {
		t.Fatalf("a message asked %d times", wantCount-1)
	}
	world.client.settings.ServiceEnabled = false
	world.client.PassiveWakeView()
	world.send(&SupportSendArgs{Surface: SupportSurfacePerson, Text: "hello"})
	if wantCount != 2 {
		t.Fatal("asked with the switch off")
	}
}

// A Sidecar's support client asks its own gate, which starts the fetcher's schedule.
func TestSidecarSupportStartsThePolicysSchedule(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Attest.FetchBaseUrls = nil
	settings.Support.ServiceEnabled = true
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	client, err := sidecar.Support()
	if err != nil {
		t.Fatal(err)
	}
	gate, err := sidecar.ComputePolicyGate()
	if err != nil {
		t.Fatal(err)
	}
	// this device has read no head of its network, before which State answers an error alone
	// (TestSupportStateRequiresAReadableInstalledNetworkPolicy): the network's settings are given here, so that State
	// reads on to the policy's line. Every other source is the Sidecar's own
	sources := *client.currentSources().SupportSources
	sources.Network = testSupportStateNetwork(func() (*SupportNetworkSettings, error) { return defaultSupportNetworkSettings(), nil })
	client.SetSources(&sources)
	if state, err := client.State(); err != nil || state.Reason != SupportStateNoHost {
		t.Fatalf("with no policy: %+v, %v", state, err)
	}
	select {
	case <-gate.Wanted():
		t.Fatal("reading the state started the schedule")
	default:
	}
	client.PassiveWakeView()
	select {
	case <-gate.Wanted():
	default:
		t.Fatal("a page that opened started no schedule")
	}
}

// A clock at whose first wait ended is called, so a schedule on it makes one pass.
type testAttestOnePassClock struct {
	Clock
	ended func()
}

func (self *testAttestOnePassClock) After(timeout time.Duration) <-chan time.Time {
	self.ended()
	return nil
}

// Support that no list names an address for opens by itself once a newer list does: the same client on the same store,
// with no new build and nothing started again.
func TestSupportOpensOnceANewerListNamesItsAddress(t *testing.T) {
	policies := newTestAttestGateWorld(t, false)
	server := newTestAttestPolicyServer(t)
	fetcher := policies.fetcher(t, server.source(t, testAttestPolicyBasePath))
	world := newTestSupportWorld(t)
	sources := world.sources.all()
	sources.Policy = policies.policyStore
	sources.WantPolicy = policies.gate.want
	world.client.SetSources(sources)
	// what runs on its own beside the client: the schedule, one pass of it, and the state watch's read after
	onePass := func() *SupportStateView {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		fetcher.run(ctx, &testAttestOnePassClock{Clock: policies.clock, ended: cancel})
		world.client.publishState()
		change, _ := world.client.StateChange()
		if change.State == nil {
			t.Fatal("no state")
		}
		return change.State
	}
	world.client.PassiveWakeView()
	if state := onePass(); state.Open || state.Reason != SupportStateNoHost {
		t.Fatalf("a list with no line: %+v", state)
	}
	// the same list with a line and nobody but URnetwork on it
	document := testAttestPolicyVersion(t, 4)
	named := bytes.Replace(document, []byte("  \"custody\": ["), []byte("  \"support\": {\"host\": \""+testSupportServiceHost+"\", \"subprocessors\": []},\n  \"custody\": ["), 1)
	if bytes.Equal(named, document) {
		t.Fatal("the list took no line")
	}
	server.put("4.json", named)
	server.put("4.json.sig", testAttestSign(t, policies.keys.release, ComputePolicyNamespace, named))
	if state := onePass(); !state.Open || state.Reason != "" {
		t.Fatalf("a list that names the address: %+v", state)
	}
}
