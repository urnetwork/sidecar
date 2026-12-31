//go:build !ios_extension && !sidecar_http

// A seal on a device whose own ReaderKey is not at gkm yet (DESIGN-COMPUTE §25.6; DESIGN §10.5): a network's first device
// makes its first upload while the exchange still loads the network's state, and its next try waits on a backoff, so a
// person who connected a service in between signed in and was refused. On oauth_seal_test.go's world, the device's own
// keys and their upkeep being a real Sidecar's, as the daemon composes them.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Sidecar's host, one level below the world's device, which so answers whatever both do.
type testDeviceSealSidecarKeys struct {
	*deviceSealSidecarHost
}

// A device of the world whose own ReaderKeys are a Sidecar's, with all that its host says of them.
type testDeviceSealComingKeyHost struct {
	*testDeviceSealDevice
	testDeviceSealSidecarKeys
}

func (self *testDeviceSealComingKeyHost) ownReaderKeys() ([]*deviceSealOwnKey, error) {
	return self.deviceSealSidecarHost.ownReaderKeys()
}

func (self *testDeviceSealComingKeyHost) ownPrivateKey(keySha256 []byte) (hpke.PrivateKey, error) {
	return self.deviceSealSidecarHost.ownPrivateKey(keySha256)
}

// A consented desktop whose upkeep runs and had its first upload refused as api is while it loads the network's state:
// the next try waits on the world's clock.
type testDeviceSealComingKey struct {
	world  *testDeviceSealWorld
	sealer *DeviceSealer
	upkeep *GkmUpkeep
	api    *gkmTestUpkeepApi
	repoId Id
}

func newTestDeviceSealComingKey(t *testing.T) *testDeviceSealComingKey {
	t.Helper()
	world := newTestDeviceSealWorld(t)
	member, networkId := NewId(), NewId()
	device := world.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	instance, _ := newIdentityTestSecrets(t, networkId)
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings(), networkId: &networkId, identity: &SidecarIdentity{
		NetworkId: networkId, SidecarId: device.id, IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}}
	api := &gkmTestUpkeepApi{readerKeyErr: errors.New("the exchange has not loaded the network's state")}
	args, err := sidecar.GkmUpkeepArgs(api, nil)
	if err != nil {
		t.Fatal(err)
	}
	// what a bare Sidecar has none of: its identity's signature, api's time and a forwarding Delegation
	args.Sign, args.Clock, args.clockRead, args.forwardingKey = device.signer.sign, world.clock, nil, nil
	upkeep, err := NewGkmUpkeep(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upkeep.Close)
	awaitGkmUpkeepPasses(upkeep, 0)
	if taken, tried := api.readerKeyCounts(); taken != 0 || tried == 0 {
		t.Fatalf("the first pass sent the key %d times and gkm took %d", tried, taken)
	}
	host := &testDeviceSealComingKeyHost{testDeviceSealDevice: device,
		testDeviceSealSidecarKeys: testDeviceSealSidecarKeys{deviceSealSidecarHost: &deviceSealSidecarHost{sidecar: sidecar}}}
	sealer, err := newDeviceSealer(&deviceSealerArgs{Host: host, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	return &testDeviceSealComingKey{world: world, sealer: sealer, upkeep: upkeep, api: api, repoId: world.newRepo(member)}
}

// What gkm's fake answers each upload from here on, nil to take it.
func (self *testDeviceSealComingKey) answer(err error) {
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	self.api.readerKeyErr = err
}

// The person's token is sealed though gkm had no key of this device's as it came: the seal has the upkeep send the key at
// once, with no try of its backoff's due, the clock standing still, and goes on by the upkeep's word that gkm took it.
func TestDeviceSealWaitsForItsOwnKeyOnItsWay(t *testing.T) {
	coming := newTestDeviceSealComingKey(t)
	coming.answer(nil)
	began, value := coming.world.clock.Now(), []byte("the refresh token of a sign-in seconds after the enrollment")
	secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	if err := secret.Seal(t.Context(), coming.sealer, coming.repoId, value); err != nil {
		t.Fatalf("a seal while the device's key was on its way: %v", err)
	}
	if now := coming.world.clock.Now(); !now.Equal(began) {
		t.Fatalf("the clock went from %s to %s", began, now)
	}
	if taken, _ := coming.api.readerKeyCounts(); taken != 1 {
		t.Errorf("gkm took %d keys of the device's", taken)
	}
	if opened, _, err := secret.Open(t.Context(), coming.sealer, coming.repoId); err != nil || !bytes.Equal(opened, value) {
		t.Errorf("the device opened %q: %v", opened, err)
	}
}

// A key that gkm never takes holds a seal no longer than its wait, and the refusal says so; a caller who leaves ends it
// at once.
func TestDeviceSealWaitForItsOwnKeyEnds(t *testing.T) {
	coming := newTestDeviceSealComingKey(t)
	secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	seal := func(ctx context.Context) <-chan error {
		ended := make(chan error, 1)
		go func() { ended <- secret.Seal(ctx, coming.sealer, coming.repoId, []byte("a token")) }()
		return ended
	}
	wait := DefaultDeviceSealSettings().OwnKeyWait
	awaitWait := func(waitCount int) {
		for {
			set, changed := coming.world.clock.waitAt(waitCount, coming.world.clock.Now().Add(wait))
			if set {
				return
			}
			<-changed
		}
	}

	left, leave := context.WithCancel(t.Context())
	waitCount := coming.world.clock.waitCount.Value()
	ended := seal(left)
	awaitWait(waitCount)
	leave()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("a seal whose caller left: %v", err)
	}

	waitCount = coming.world.clock.waitCount.Value()
	ended = seal(t.Context())
	awaitWait(waitCount)
	select {
	case err := <-ended:
		t.Fatalf("a seal ended before its wait: %v", err)
	default:
	}
	func() {
		coming.world.clock.stateLock.Lock()
		defer coming.world.clock.stateLock.Unlock()
		coming.world.clock.firesWaits = true
	}()
	coming.world.clock.Advance(wait)
	if err := <-ended; !errors.Is(err, ErrDeviceSealNoReaderKey) {
		t.Errorf("a seal whose key never came: %v", err)
	}
	if 0 < len(secret.Entries) {
		t.Errorf("a refused seal left %d entries", len(secret.Entries))
	}
}

// A lapsed key is no key: a laptop back after more than a week seals to the one its upkeep signs then.
func TestDeviceSealWaitsForAFreshKeyAfterItsLastLapsed(t *testing.T) {
	coming := newTestDeviceSealComingKey(t)
	coming.answer(nil)
	secret := &DeviceSealedSecret{Purpose: "desktop-client.apps.example", Platform: DeviceSealPlatformDesktop}
	for week := range 2 {
		if err := secret.Seal(t.Context(), coming.sealer, coming.repoId, []byte("a token that rotates")); err != nil {
			t.Fatalf("week %d: %v", week, err)
		}
		if taken, _ := coming.api.readerKeyCounts(); taken != week+1 {
			t.Fatalf("week %d: gkm took %d keys", week, taken)
		}
		coming.world.clock.Advance(GkmReaderKeyLifetime + time.Hour)
	}
}
