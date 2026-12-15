//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Under the tag, the barrier a sign-in save in a named network passes once it planned (acl_tls_block_save.network,
// keyed by that network) is where an enrollment in another network lands between the apps' read of the names and the
// save: a schedule moving the hosted Sidecar's network there sees the confirmed routes refused with
// ErrTlsSignInWrongNetwork and no head saved, and the same save, once the network is back, passes the barrier again and
// lands.

package sidecar_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A confirmed save held at its network barrier while the Sidecar's network moves saves nothing; the same save once the
// network is back lands.
func TestTlsPublishRulesRefuseASaveWhoseNetworkMovedWhileItPlanned(t *testing.T) {
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	running := world.host(network, nil)
	testCarryConfirmedOnly(t, world.standing(running, network))
	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	networkId := network.NetworkId()
	elsewhere := sidecar.NewId()
	var stateLock sync.Mutex
	passes := 0
	restore := func() {}
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if name != sidecar.AclTlsBlockSaveBarrierNetwork || key != networkId.String() {
			return
		}
		stateLock.Lock()
		defer stateLock.Unlock()
		passes += 1
		if passes == 1 {
			restore = running.MoveNetworkForTest(&elsewhere)
		}
	}})
	passed := func() int {
		stateLock.Lock()
		defer stateLock.Unlock()
		return passes
	}

	version := network.Heads().Version()
	_, err := running.SetTlsRoutes(ctx, networkId, testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed)
	func() {
		stateLock.Lock()
		defer stateLock.Unlock()
		restore()
	}()
	if !errors.Is(err, sidecar.ErrTlsSignInWrongNetwork) || passed() != 1 {
		t.Fatalf("the save whose network moved: %v, the barrier passed %d times", err, passed())
	}
	if network.Heads().Version() != version {
		t.Fatal("a save whose network moved saved a head")
	}

	// the network back, the same save lands
	result, err := running.SetTlsRoutes(ctx, networkId, testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed)
	sidecar.SetTestHooks(nil)
	if err != nil || result.Rules != sidecar.TlsSignInRulesSaved || passed() != 2 {
		t.Fatalf("the save once the network was back: %+v, %v, the barrier passed %d times", result, err, passed())
	}
	if network.Heads().Version() <= version {
		t.Fatal("the save once the network was back saved no head")
	}
}
