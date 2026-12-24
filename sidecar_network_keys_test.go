//go:build !ios_extension

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The network's key client asks the followed log for its fork, and a hold for a feature this release lacks is none.
func TestTheKeyClientAsksTheFollowedLogForItsFork(t *testing.T) {
	core := &Sidecar{}
	if err := core.configFork(); err != nil {
		t.Errorf("with no follower: %v", err)
	}
	world := newTestRefusedBaseWorld(t)
	client := world.client(nil)
	held := world.caughtUp(client).Pin().GetVersion()
	core.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	if err := core.configFork(); err != nil {
		t.Errorf("while it follows: %v", err)
	}
	world.forge()
	world.expectStopped("the device that followed", client, held, 0)
	if err := core.configFork(); !errors.Is(err, ErrConfigFork) {
		t.Errorf("stopped at a refused base: %v", err)
	}
}

func TestTheKeyClientsForkIsNoHold(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestConfigClientWorld(t)
	net := world.net
	net.log.authFeatures = AuthFeatureAgentRepos
	client := world.client(nil)
	world.caughtUp(client)
	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[32]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, configVersion)
	world.publish()
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	if hold := testFeatureStopped(t, client); !hold.Held() {
		t.Fatalf("the client stopped at %v", hold)
	}
	core := &Sidecar{}
	core.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	if err := core.configFork(); err != nil {
		t.Errorf("a hold answers as a fork: %v", err)
	}
}
