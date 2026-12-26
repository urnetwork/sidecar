//go:build !sidecar_http && !js

package sidecar

// A device's key published again where the platform lost it (client_key_listing.go).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// A platform's listing of one client's key, and the client's half of publishing it.
type testClientKeyPlatform struct {
	privateKey ed25519.PrivateKey
	// What the platform lists, nil for no key, and its failure to answer.
	listed  *connect.GetClientKeyResult
	readErr error
	// Tells of each publication, whose key the platform lists from then on.
	published chan []byte
	// Ends the wait for the start's own publication once closed.
	started chan struct{}
	reads   chan struct{}
}

// The public half of the key the client signs with.
func (self *testClientKeyPlatform) PublicKey() ed25519.PublicKey {
	return self.privateKey.Public().(ed25519.PublicKey)
}

// The seed of the key the client signs with.
func (self *testClientKeyPlatform) Seed() []byte { return self.privateKey.Seed() }

// Notes the seed that was published.
func (self *testClientKeyPlatform) SetSeed(seed []byte) error {
	self.published <- bytes.Clone(seed)
	return nil
}

// Waits for the client to start, or for ctx.
func (self *testClientKeyPlatform) WaitForPublication(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.started:
		return nil
	}
}

// Tells of the read, and answers the platform's listing.
func (self *testClientKeyPlatform) read() (*connect.GetClientKeyResult, error) {
	self.reads <- struct{}{}
	return self.listed, self.readErr
}

// A platform that lists nothing yet, its client's key made from a fixed seed so that each run publishes the same.
func newTestClientKeyPlatform() *testClientKeyPlatform {
	return &testClientKeyPlatform{
		privateKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize)),
		published:  make(chan []byte, 4),
		started:    make(chan struct{}),
		reads:      make(chan struct{}, 4),
	}
}

// Whichever part of the key the platform lost, the device publishes its same key again, and one still listed whole it
// leaves alone (WEB-4).
func TestClientKeyListingPutsBackWhatThePlatformLost(t *testing.T) {
	postQuantumKey := &connect.GetClientPostQuantumKeyResult{Kind: "ml-dsa-87", Hash: bytes.Repeat([]byte{7}, 32)}
	own := newTestClientKeyPlatform().PublicKey()
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, test := range []struct {
		name        string
		postQuantum bool
		listed      *connect.GetClientKeyResult
		readErr     error
		republished bool
	}{
		{name: "listed whole", postQuantum: true, listed: &connect.GetClientKeyResult{PublicKey: own, PostQuantumKey: postQuantumKey}},
		{name: "listed, none post-quantum published", listed: &connect.GetClientKeyResult{PublicKey: own}},
		{name: "none listed", postQuantum: true, listed: &connect.GetClientKeyResult{}, republished: true},
		{name: "its post-quantum half lost", postQuantum: true, listed: &connect.GetClientKeyResult{PublicKey: own}, republished: true},
		{name: "another listed", postQuantum: true, listed: &connect.GetClientKeyResult{PublicKey: other, PostQuantumKey: postQuantumKey}, republished: true},
		{name: "no answer", postQuantum: true, readErr: errors.New("synthetic outage"), republished: true},
	} {
		platform := newTestClientKeyPlatform()
		platform.listed, platform.readErr = test.listed, test.readErr
		close(platform.started)
		listing := newClientKeyListing(platform, test.postQuantum, NewNoopLogger(), platform.read)
		republished, err := listing.restore(t.Context())
		if err != nil || republished != test.republished || len(platform.published) != map[bool]int{true: 1}[test.republished] {
			t.Errorf("%s: published again %v, %d times: %v", test.name, republished, len(platform.published), err)
			continue
		}
		if republished {
			if seed := <-platform.published; !bytes.Equal(seed, platform.Seed()) {
				t.Errorf("%s: it published another key", test.name)
			}
		}
	}
}

// A new resident is one look, which waits for the start's own publication, and resets that come meanwhile ask for no
// more than one other.
func TestClientKeyListingLooksAtEachNewResident(t *testing.T) {
	platform := newTestClientKeyPlatform()
	platform.listed = &connect.GetClientKeyResult{}
	listing := newClientKeyListing(platform, true, NewNoopLogger(), platform.read)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	listing.residentStarted()
	listing.residentStarted()
	go listing.run(ctx)
	if len(platform.reads) != 0 {
		t.Error("it read the listing before the start's publication ended")
	}
	close(platform.started)
	testAwait(t, platform.published, "the key's publication")
	listing.residentStarted()
	testAwait(t, platform.published, "the key's publication at the next resident")
	cancel()
	testAwait(t, listing.done, "the end of the looks")
	if count := len(platform.reads); count != 2 {
		t.Errorf("two residents were %d looks", count)
	}
}

// Only a whole reset of the resident's tells of a new resident.
func TestPushClientTellsOfEachResidentsStart(t *testing.T) {
	fixture := newTestSubprotocol(t, nil)
	started := make(chan struct{}, 4)
	client, err := newPushClient(t.Context(), &PushClientEnv{
		Subprotocol:     fixture.subprotocol,
		Store:           newTestPushStore(),
		Clock:           newTestEnvelopeClock(),
		Log:             NewNoopLogger(),
		ResidentStarted: func() { started <- struct{}{} },
	}, func(ctx context.Context, cursor []byte) (*protocol.PollResponse, error) {
		return &protocol.PollResponse{Reset_: &protocol.PushReset{Epoch: 1, Complete: true}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	platform := connect.Peer{TransportType: connect.TransportTypeH1}
	send := func(reset *protocol.PushReset) {
		fixture.receive(connect.ControlId, testPushFrame(t, protocol.MessageType_PUSH_RESET, reset), platform)
	}
	send(&protocol.PushReset{Epoch: 9, Versions: []*protocol.TopicVersion{{Topic: PushTopicTeam, Version: 3}}})
	send(&protocol.PushReset{Epoch: 9, Complete: true})
	testAwait(t, started, "the first resident's start")
	send(&protocol.PushReset{Epoch: 10, Complete: true})
	testAwait(t, started, "the next resident's start")
	if count := len(started); count != 0 {
		t.Errorf("two residents' resets told of %d more", count)
	}
}

// A running generation looks at its own key at its resident's reset, and at a reconnect, which a platform that hosts no
// push follows with no reset.
func TestAGenerationLooksAtItsKeyAtEachNewResident(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(platform))
	awaitTestRunningGeneration(sidecar, 1)
	generation := sidecar.runningGeneration().leg.(*sidecarConnectGeneration)
	// the listing reads both only once a resident's start is told, and none was yet
	keys := newTestClientKeyPlatform()
	keys.listed = &connect.GetClientKeyResult{}
	close(keys.started)
	generation.keyListing.keys, generation.keyListing.read = keys, keys.read

	generation.subprotocol.receive(connect.SourceId(connect.ControlId), testPushFrame(t, protocol.MessageType_PUSH_RESET, &protocol.PushReset{
		Epoch: 1, Complete: true,
	}), connect.Peer{TransportType: connect.TransportTypeH1})
	testAwait(t, keys.reads, "the look at the resident's reset")
	testAwait(t, keys.published, "the key's publication at the resident's reset")

	for _, step := range []struct {
		connected bool
		state     SidecarState
	}{{connected: true, state: SidecarStateOnline}, {connected: false, state: SidecarStateOffline}, {connected: true, state: SidecarStateOnline}} {
		platform.connected.Set(step.connected)
		awaitSidecarStatus(t, sidecar, atStatus(step.state, 1))
	}
	testAwait(t, keys.reads, "the look at a reconnect")
	testAwait(t, keys.published, "the key's publication at a reconnect")
}
