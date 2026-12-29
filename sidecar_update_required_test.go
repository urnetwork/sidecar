//go:build !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A Sidecar whose follower follows client, and what UpdateRequired answered at each upgrade_required it told.
func testUpgradeHoldSidecar(client *ConfigClient) (*Sidecar, chan bool) {
	device := &Sidecar{
		log:            NewNoopLogger(),
		lifecycle:      sidecarLifecycle{state: SidecarStateOnline, generation: 1},
		eventCallbacks: NewCallbackList[func(sidecarQueuedEvent)](),
	}
	// a new device's follower doesn't stand yet
	follower := &SidecarConfigFollower{sidecar: device, client: client, state: NewMonitorValue(SidecarConfigFollowerCatchingUp)}
	device.configFollower.Store(follower)
	told := make(chan bool, 4)
	device.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventUpgradeRequired {
			told <- device.UpdateRequired()
		}
	})
	go follower.tellUpgradeHold(client)
	return device, told
}

// The network turns a feature on that this version lacks: the device says so by the time it tells of it, when the feature
// comes and when a new device starts past it. The version that knows it says nothing.
func TestUpdateRequiredWhileTheLogIsHeld(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	net := world.net
	net.log.authFeatures = AuthFeatureAgentRepos
	net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	world.publish()
	settings := func() *ConfigClientSettings {
		settings := DefaultConfigClientSettings()
		settings.RetainFullTail = true
		return settings
	}
	client := world.client(settings())
	world.caughtUp(client)
	device, told := testUpgradeHoldSidecar(client)
	if device.UpdateRequired() {
		t.Fatal("asks for an update while it follows the log")
	}

	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, configVersion)
	world.publish()
	tells := func(what string, told chan bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		select {
		case required := <-told:
			if !required {
				t.Fatalf("%s: told before it could be asked for", what)
			}
		case <-ctx.Done():
			t.Fatalf("%s: never told", what)
		}
	}
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	tells("the feature came", told)

	// a new device, whose first page starts at the base it can't read
	later := &testConfigClientWorld{t: t, net: net, projection: newTestConfigProjection(net), heads: newTestConfigHeadReader(net),
		store: newTestConfigClientStore(), clock: newTestConfigClock(), gkm: &testConfigGkm{}}
	later.projection.retainedFrom = net.n
	started, startedTold := testUpgradeHoldSidecar(later.client(nil))
	tells("a new device", startedTold)

	for what, held := range map[string]*Sidecar{"the feature came": device, "a new device": started} {
		if !held.UpdateRequired() {
			t.Fatalf("%s: no update asked for", what)
		}
	}

	// a start on what this version kept, before it could read the log: the old version still says so, and the one that knows
	// the feature doesn't, which goes on past it as soon as it reads
	client.Close()
	unread := func(what string, required bool) {
		t.Helper()
		closed := &testClosedProjection{testConfigProjection: world.projection, opened: make(chan struct{})}
		started := world.clientWith(settings(), func(args *ConfigClientArgs) { args.Projection = closed })
		defer started.Close()
		if hold := started.Fork(); !hold.Held() {
			t.Fatalf("%s: the kept log isn't held: %v", what, hold)
		}
		device, told := testUpgradeHoldSidecar(started)
		if device.UpdateRequired() != required {
			t.Errorf("%s, with the log not read yet: asks for an update: %t", what, !required)
		}
		if required {
			tells(what, told)
			return
		}
		close(closed.opened)
		world.caughtUp(started)
		if len(told) != 0 || device.UpdateRequired() {
			t.Errorf("%s: asks for an update", what)
		}
	}
	unread("the old version again", true)
	WithAuthFeaturesImplementedForTest(t, AuthFeatureAgentRepos, nil)
	unread("the version that knows the feature", false)
	updated := world.client(settings())
	world.caughtUp(updated)
	if device, _ := testUpgradeHoldSidecar(updated); device.UpdateRequired() {
		t.Fatal("the version that knows the feature asks for an update")
	}
}

// Only what an update ends asks for one: not a fork, not the wait of a log that is read again, and nothing without a log.
func TestUpdateRequiredForAHoldAlone(t *testing.T) {
	if (&Sidecar{}).UpdateRequired() {
		t.Fatal("asks for an update before any log is followed")
	}
	for what, test := range map[string]struct {
		stop     *ConfigForkError
		required bool
	}{
		"follows":                      {stop: nil, required: false},
		"fork":                         {stop: &ConfigForkError{N: 3, Reason: "another chain"}, required: false},
		"rederiving":                   {stop: &ConfigForkError{N: 3, UpgradeRequired: AuthFeatureAgentRepos, Rederiving: true}, required: false},
		"held":                         {stop: &ConfigForkError{N: 3, UpgradeRequired: AuthFeatureAgentRepos}, required: true},
		"held at a word of the policy": {stop: &ConfigForkError{N: 3, UnknownWord: true}, required: true},
	} {
		client := &ConfigClient{}
		client.startFork.Store(test.stop)
		for state, required := range map[SidecarConfigFollowerState]bool{
			SidecarConfigFollowerCatchingUp: test.required,
			SidecarConfigFollowerStanding:   test.required,
			SidecarConfigFollowerClosed:     false,
		} {
			device := &Sidecar{}
			device.configFollower.Store(&SidecarConfigFollower{sidecar: device, client: client, state: NewMonitorValue(state)})
			if device.UpdateRequired() != required {
				t.Errorf("%s, %s: asks for an update: %t", what, state, !required)
			}
		}
	}
}
