//go:build linux

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
)

// S8BridgeWindowFixture carries a native daemon's link over the private in-process exchange.
// The daemon's own API mints each authenticated child and its production bridge signs the
// window delegation. The ordinary T2 issuer seals the network, subject and delegation.
type S8BridgeWindowFixture struct {
	net      *Net
	api      *FakeApi
	platform *bridgeNetFakePlatform
	controls *bridgeNetControls
	source   connect.Id
	target   connect.Id
	network  sidecar.Id
	// The viewer clients cut off from the advertiser, including retired children until the link heals.
	// Nil when the link is healthy. Held under platform.stateLock.
	partitionedClients map[connect.Id]struct{}
}

func NewS8BridgeWindowFixture(net *Net, viewer, advertiser *sidecar.SidecarIdentity) (*S8BridgeWindowFixture, error) {
	if net.OnPlatform() || viewer == nil || advertiser == nil || viewer.NetworkId != advertiser.NetworkId ||
		viewer.ClientId == advertiser.ClientId {
		return nil, errors.New("the S8 bridge window requires two private exchange clients in the same network")
	}
	api, err := net.Api()
	if err != nil {
		return nil, err
	}
	platform := newBridgeNetFakePlatform(net, DefaultBridgeNetSettings())
	for _, identity := range []*sidecar.SidecarIdentity{viewer, advertiser} {
		clientId := connect.Id(identity.ClientId)
		if net.exchange.client(clientId) == nil {
			return nil, fmt.Errorf("S8 client %s is missing from the private exchange", clientId)
		}
		platform.clients[clientId] = &bridgeNetFakeClient{
			networkId: identity.NetworkId, subjectClientId: clientId, subjectSidecarId: identity.SidecarId,
		}
	}
	return &S8BridgeWindowFixture{
		net: net, api: api, platform: platform, controls: newBridgeNetControls(),
		source: connect.Id(viewer.ClientId), target: connect.Id(advertiser.ClientId), network: viewer.NetworkId,
	}, nil
}

func (fixture *S8BridgeWindowFixture) Close() {
	fixture.SetPartitioned(false)
	fixture.controls.close()
}

// SetPartitioned cuts or heals the viewer's discovery and data links to the enrolled advertiser.
// The viewer's primary client carries the watch. Its authenticated child clients carry the service traffic.
func (fixture *S8BridgeWindowFixture) SetPartitioned(partitioned bool) {
	platform := fixture.platform
	platform.stateLock.Lock()
	defer platform.stateLock.Unlock()
	if !partitioned {
		for id := range fixture.partitionedClients {
			fixture.net.SetLink(id, fixture.target, nil)
		}
		fixture.partitionedClients = nil
		return
	}
	if fixture.partitionedClients == nil {
		fixture.partitionedClients = map[connect.Id]struct{}{}
	}
	for id, client := range platform.clients {
		if client.subjectClientId == fixture.source {
			fixture.partitionClient(id)
		}
	}
}

// Called for a viewer client while the platform lock is held.
func (fixture *S8BridgeWindowFixture) partitionClient(id connect.Id) {
	fixture.net.SetLink(id, fixture.target, &LinkConditions{Partition: true})
	fixture.partitionedClients[id] = struct{}{}
}

// DelegatedDataContracts counts issued forward contracts for this viewer's child windows to the enrolled advertiser.
func (fixture *S8BridgeWindowFixture) DelegatedDataContracts() int {
	fixture.controls.stateLock.Lock()
	defer fixture.controls.stateLock.Unlock()
	count := 0
	for _, contract := range fixture.controls.contracts {
		stored := contract.Stored
		if !contract.Companion && !contract.Minted && contract.Issued() && contract.DestinationId == fixture.target &&
			contract.ProvideMode == protocol.ProvideMode_Network && stored.GetContractClass() == protocol.ContractClass_ContractClassData &&
			bytes.Equal(stored.GetSourceSubjectClientId(), fixture.source.Bytes()) &&
			bytes.Equal(stored.GetSourceNetworkId(), fixture.network.Bytes()) && len(stored.GetWindowDelegation()) != 0 {
			count++
		}
	}
	return count
}

func (fixture *S8BridgeWindowFixture) Generator(ctx context.Context, source, target connect.Id, credentials connect.NetworkClientCredentials) connect.MultiClientGenerator {
	return &s8BridgeWindowGenerator{
		ctx: ctx, fixture: fixture, source: source, target: target, credentials: credentials,
	}
}

type s8BridgeWindowGenerator struct {
	ctx         context.Context
	fixture     *S8BridgeWindowFixture
	source      connect.Id
	target      connect.Id
	credentials connect.NetworkClientCredentials
}

func (window *s8BridgeWindowGenerator) NextDestinations(_ int, excluded []connect.MultiHopId, _ string) (map[connect.MultiHopId]connect.DestinationStats, error) {
	destinations := map[connect.MultiHopId]connect.DestinationStats{}
	if window.source != window.fixture.source || window.target != window.fixture.target {
		return destinations, nil
	}
	target, err := connect.NewMultiHopId(window.target)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(excluded, target) {
		destinations[target] = connect.DestinationStats{}
	}
	return destinations, nil
}

func (window *s8BridgeWindowGenerator) FixedDestinationSize() (int, bool) { return 1, true }

func (window *s8BridgeWindowGenerator) NewClientArgs() (*connect.MultiClientGeneratorClientArgs, error) {
	fixture := window.fixture
	if window.source != fixture.source || window.target != fixture.target || window.credentials == nil {
		return nil, errors.New("the S8 fixture opens a window only for its enrolled pair")
	}
	auth, err := window.credentials.AuthNetworkClient(window.ctx, &connect.AuthNetworkClientArgs{
		Description: "S8 discovery fixture window", DeviceSpec: "ur-bridge", SourceClientId: &window.source,
	})
	if err != nil {
		return nil, err
	}
	if auth == nil || auth.Error != nil {
		return nil, errors.New("the S8 fixture API refused the child client")
	}
	child := fixture.api.clientOfToken(auth.ByClientJwt)
	if child == nil || child.sourceClientId != sidecar.Id(window.source) || !child.strictExp || !child.adminRefused {
		return nil, errors.New("the S8 fixture API gave no strict child for the viewer")
	}
	id := connect.Id(child.clientId)
	platform := fixture.platform
	platform.stateLock.Lock()
	defer platform.stateLock.Unlock()
	parent := platform.clients[window.source]
	if child.networkId != parent.networkId {
		return nil, errors.New("the S8 child belongs to another network")
	}
	platform.clients[id] = &bridgeNetFakeClient{
		networkId: parent.networkId, subjectClientId: parent.subjectClientId, subjectSidecarId: parent.subjectSidecarId,
	}
	if fixture.partitionedClients != nil {
		fixture.partitionClient(id)
	}
	return &connect.MultiClientGeneratorClientArgs{ClientId: id, ClientAuth: &connect.ClientAuth{ByJwt: auth.ByClientJwt}}, nil
}

func (window *s8BridgeWindowGenerator) NewClientSettings() *connect.ClientSettings {
	return netClientSettings()
}

func (window *s8BridgeWindowGenerator) NewClient(ctx context.Context, args *connect.MultiClientGeneratorClientArgs, settings *connect.ClientSettings) (*connect.Client, error) {
	fixture := window.fixture
	control := &bridgeNetControl{ctx: ctx, clientId: args.ClientId, platform: fixture.platform, workers: fixture.controls}
	client := fixture.net.exchange.addClientWithControl(ctx, "S8 discovery window", args.ClientId, settings, control)
	ack := make(chan error, 1)
	client.Client.ContractManager().SetProvideModesWithReturnTrafficWithOobAckCallback(map[protocol.ProvideMode]bool{
		protocol.ProvideMode_Network: true,
	}, func(err error) { ack <- err })
	ready, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case err := <-ack:
		if err != nil {
			client.Client.Cancel()
			return nil, err
		}
		return client.Client, nil
	case <-ready.Done():
		client.Client.Cancel()
		return nil, ready.Err()
	}
}

func (window *s8BridgeWindowGenerator) RemoveClientWithArgs(_ *connect.Client, args *connect.MultiClientGeneratorClientArgs) {
	window.RemoveClientArgs(args)
}

func (window *s8BridgeWindowGenerator) RemoveClientArgs(args *connect.MultiClientGeneratorClientArgs) {
	platform := window.fixture.platform
	platform.stateLock.Lock()
	delete(platform.clients, args.ClientId)
	platform.stateLock.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(window.ctx), time.Second)
	defer cancel()
	_, _ = window.credentials.RemoveNetworkClient(ctx, &connect.RemoveNetworkClientArgs{ClientId: args.ClientId})
}
