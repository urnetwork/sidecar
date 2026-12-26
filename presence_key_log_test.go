//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// An approval key's way through the network's log: a real follower reads what api took, and nothing puts the key into
// this device's state by hand. The page and an app read their keys right after the person added one, and must find it.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api of a network whose log a real client follows: what it takes it serves from then on, or once the test serves it.
type testPresenceLogApi struct {
	*testBridgeFileApi
	world *testConfigClientWorld
	late  bool
}

func (self *testPresenceLogApi) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.testBridgeFileApi.RoundTrip(request)
	if err == nil && !self.late {
		self.world.publish()
	}
	return response, err
}

// A member's device, admitted with capabilities, that follows its network's log, the follow at most followTimeout long.
func newTestPresenceLogDevice(t *testing.T, followTimeout time.Duration, capabilities uint32) (*Sidecar, *ConfigClient, *testPresenceLogApi) {
	t.Helper()
	world := newTestConfigClientWorld(t)
	net := world.net
	memberId, laptop := net.consentedMember("m")
	device := net.device("the only device", memberId)
	running := newTestBridgeFileSidecar(t, net.networkId, device.sidecarId)
	admit := net.admission(device, nil, false, 0, capabilities)
	admit.IdentityPublicKey = bytes.Clone(running.currentIdentity().IdentityPublicKey)
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)

	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	running.clock = clock
	api := &testPresenceLogApi{testBridgeFileApi: &testBridgeFileApi{net: net}, world: world}
	sidecarApi, err := newSidecarApi(running.settings, api, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecarApi.SetByJwt("a-synthetic-client-token-for-the-key-tests")
	sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) {
		return "a-synthetic-proof", nil
	})
	running.sidecarApi = sidecarApi

	settings := DefaultConfigClientSettings()
	settings.FollowTimeout = followTimeout
	client := world.client(settings)
	world.publish()
	world.caughtUp(client)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	running.configFollower.Store(&SidecarConfigFollower{
		sidecar: running, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, ctx: ctx, cancel: cancel, clock: clock, log: running.log,
	})
	t.Cleanup(running.InstallAuthority(client.Authority()))
	return running, client, api
}

// The page's channel of approvals over running, with a browser to add a key in.
func newTestPresenceLogPage(t *testing.T, running *Sidecar) (*PageApprovalChannel, *testPageBrowser) {
	t.Helper()
	channel, err := newPageApprovalChannel(t.Context(), running, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(channel.Close)
	if err := channel.EnablePresence(newTestPagePresenceStore(t)); err != nil {
		t.Fatal(err)
	}
	return channel, newTestPageBrowser(t)
}

// What the page's next change closes.
func testPageChange(channel *PageApprovalChannel) <-chan struct{} {
	channel.stateLock.Lock()
	defer channel.stateLock.Unlock()
	return channel.changed
}

// Adds the browser's key as the page does, answering whether its statement still waits.
func addTestPageKey(t *testing.T, channel *PageApprovalChannel, browser *testPageBrowser) bool {
	t.Helper()
	status, err := channel.PresenceStatus(t.Context())
	if err != nil || status.State != PagePresenceEnroll {
		t.Fatalf("before the key: %+v %v", status, err)
	}
	step, err := channel.EnrollPresence(t.Context(), status.Confirmation)
	if err != nil {
		t.Fatal(err)
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done {
		t.Fatalf("the enrollment: %+v %v", step, err)
	}
	return step.Pending
}

// A person adds their first key in the browser: once the page says so, the card's own read finds the key.
func TestAPagesFirstKeyIsThereOnceItIsAdded(t *testing.T) {
	running, _, _ := newTestPresenceLogDevice(t, testScaled(30*time.Second), configCapabilityBrowser)
	channel, browser := newTestPresenceLogPage(t, running)
	changed := testPageChange(channel)
	if addTestPageKey(t, channel, browser) {
		t.Fatal("the key's entry still waits")
	}
	if status, err := channel.PresenceStatus(t.Context()); err != nil || status.State != PagePresenceReady || !channel.PresenceHeld() {
		t.Fatalf("right after the key was added: %+v %v", status, err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("the page was told of no change")
	}
}

// Where the entry comes later than one follow, the page hears that the key still waits, and is told when it is here.
func TestAPageIsToldWhenItsLateKeyIsThere(t *testing.T) {
	running, client, api := newTestPresenceLogDevice(t, testScaled(time.Second), configCapabilityBrowser)
	api.late = true
	channel, browser := newTestPresenceLogPage(t, running)
	if !addTestPageKey(t, channel, browser) {
		t.Fatal("a key whose entry this device can't read yet was called added")
	}
	if status, err := channel.PresenceStatus(t.Context()); err != nil || status.State != PagePresenceEnroll {
		t.Fatalf("before the entry: %+v %v", status, err)
	}
	changed := testPageChange(channel)
	api.world.publish()
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-time.After(testScaled(10 * time.Second)):
		t.Fatal("the page was not told of the key's entry")
	}
	if status, err := channel.PresenceStatus(t.Context()); err != nil || status.State != PagePresenceReady {
		t.Fatalf("after the entry: %+v %v", status, err)
	}
}

// The same on a phone or a computer: the key can be asked right after it was added, and no longer right after it was
// removed, and each entry tells the app's screens.
func TestADevicesKeyIsThereOnceItIsAddedAndGoneOnceItIsRemoved(t *testing.T) {
	running, _, _ := newTestPresenceLogDevice(t, testScaled(30*time.Second), 0)
	told := make(chan struct{}, 8)
	t.Cleanup(running.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventPresenceKeys {
			told <- struct{}{}
		}
	}))
	heard := func(what string) {
		t.Helper()
		select {
		case <-told:
		case <-time.After(testScaled(10 * time.Second)):
			t.Fatalf("no screen was told of %s", what)
		}
	}
	provider := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	key, err := running.RegisterPresenceKey(t.Context(), provider, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := running.HeldPresenceKeyId(provider); err != nil || !bytes.Equal(held, key.KeyId) {
		t.Fatalf("right after the key was added: %x %v", held, err)
	}
	heard("the new key")
	if err := running.RemovePresenceKey(t.Context(), key.KeyId, provider, SidecarActConfirmed, NewPresencePrompt(running, provider)); err != nil {
		t.Fatal(err)
	}
	if keys, err := running.PresenceKeys(nil); err != nil || len(keys) != 0 {
		t.Fatalf("right after the key was removed: %+v %v", keys, err)
	}
	if held, err := running.HeldPresenceKeyId(provider); held != nil || !errors.Is(err, ErrPresenceNoKey) {
		t.Fatalf("a key to ask for after its removal: %x %v", held, err)
	}
	heard("the removed key")
}
