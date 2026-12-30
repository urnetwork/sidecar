//go:build !sidecar_http && !ios_extension && !js

// A yes after a start waits until a follow has read the log to its end (DecideApproval).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A device that was off as the network turned on a feature its release lacks lets nobody in once it is back: a yes given
// before its log is read waits for that, and what it reads there holds the device (START-6).
func TestAnApprovalAfterAStartReadsTheLogFirst(t *testing.T) {
	WithAuthFeaturesImplementedForTest(t, 0, nil)
	world := newTestCleanupWorld(t, 100, nil)
	net, running, target := world.net, world.sidecar, NewId()
	net.log.authFeatures = AuthFeatureAgentRepos
	net.fold(net.owner, net.n, 2)
	world.catchUp()
	answerIdentityForTest(t, world, target, testBrowserBinding(t, world, target, false), true)
	item, err := running.OpenDeviceAdmission(t.Context(), target, net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	world.client.Close()

	// while it is off the network turns the feature on
	configVersion := net.log.State().Base().GetConfigVersion() + 1
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)}
	net.fold(net.owner, net.n, configVersion)
	world.world.publish()

	settings := DefaultConfigClientSettings()
	closed := &testClosedProjection{testConfigProjection: world.world.projection, opened: make(chan struct{})}
	restarted := world.world.clientWith(settings, func(args *ConfigClientArgs) { args.Projection = closed })
	defer restarted.Close()
	t.Cleanup(running.InstallAuthority(restarted.Authority()))
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	decided := make(chan error, 1)
	go func() {
		decided <- running.DecideApproval(ctx, item, SidecarDecisionApprove, SidecarActConfirmed, nil)
	}()
	for waits := false; !waits; {
		select {
		case err := <-decided:
			t.Fatalf("a yes before the log was read did not wait for it: %v", err)
		case timeout := <-world.world.clock.armed:
			waits = timeout == settings.StartReadTimeout
		}
	}
	close(closed.opened)
	if err := <-decided; !errors.Is(err, ErrConfigUpgradeRequired) {
		t.Fatalf("a yes on a device that the feature holds: %v", err)
	}
	if row := net.log.State().SidecarRow(target); row != nil {
		t.Fatalf("a held device let another in: %v", row)
	}
}
