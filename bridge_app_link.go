//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A role boundary for private app and Worker windows. The core holds
// authority while the bridge manages client replacement and packet delivery.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A dedicated bridge supplies no tun route. Its callbacks and shutdown
// are owned by one generation of the signed-in account.
type AppBridge interface {
	OpenAppLink(context.Context, []byte, []byte, *bridge.BridgeRuleLink,
		func(context.Context, *bridge.WindowDelegation) ([]byte, error),
		func(context.Context, connect.Id, connect.Id) ([]byte, error),
		func(context.Context, connect.Id) (connect.MultiClientGenerator, error),
		connect.ReceivePacketFunction, error,
	) (func() connect.UserNatClient, func(), error)
	AllowsDirectLink() bool
	WindowGenerator(func(context.Context, connect.Id, *connect.ApiMultiClientGeneratorSettings) connect.MultiClientGenerator) func(context.Context, connect.Id) (connect.MultiClientGenerator, error)
}

// A direct policy link from this app's own client to the selected device.
type AppOverlayLinks struct{ Bridge AppBridge }

var _ PageOverlayLinks = (*AppOverlayLinks)(nil)

// Even a window with no available provider must never fall back to a local dial.
var errAppNoLocalRoute = errors.New("an overlay link takes no route from the local stack")

// Only the local builder may opt into the restricted Harness target.
func (self *AppOverlayLinks) SupportsDedicatedHarness() bool {
	return self != nil && self.Bridge != nil
}

// A link's signer and key lookup die with its own window.
func (self *AppOverlayLinks) OpenLink(ctx context.Context, args *PageOverlayLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	if !self.SupportsDedicatedHarness() || args == nil {
		return nil, ErrBridgeDelegationRefused
	}
	sign := func(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
		if args.Sign == nil {
			return nil, ErrBridgeDelegationRefused
		}
		req, err := AppDelegationRequest(delegation)
		if err != nil {
			return nil, err
		}
		return args.Sign(req)
	}
	key := func(ctx context.Context, target, client connect.Id) ([]byte, error) {
		if args.Binding == nil {
			return nil, ErrBridgeDelegationRefused
		}
		return args.Binding(ctx, Id(client))
	}
	linkCtx, cancel := context.WithCancel(ctx)
	client, closeLink, err := self.Bridge.OpenAppLink(linkCtx, args.NetworkId.Bytes(), args.SidecarId.Bytes(), args.Link,
		sign, key, self.Bridge.WindowGenerator(args.NewGenerator), receive, errAppNoLocalRoute)
	if err != nil {
		cancel()
		return nil, err
	}
	id, err := IdFromBytes(args.Link.GetTargetClientId())
	if err != nil {
		cancel()
		closeLink()
		return nil, err
	}
	return &appOverlayLink{
		source: connect.SourceId(connect.Id(args.ClientId)), target: id, client: client,
		closeLink: closeLink, cancel: cancel, changed: make(chan struct{}),
	}, nil
}

// What the link asks to have signed, from the body it would sign.
func AppDelegationRequest(delegation *bridge.WindowDelegation) (*BridgeDelegationRequest, error) {
	ids := []Id{}
	for _, idBytes := range [][]byte{delegation.GetNetworkId(), delegation.GetSubjectSidecarId(), delegation.GetWindowClientId(), delegation.GetTargetSidecarId()} {
		id, err := IdFromBytes(idBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: a delegation's id", ErrBridgeDelegationRefused)
		}
		ids = append(ids, id)
	}
	if 0 < len(delegation.GetShareId()) {
		return nil, fmt.Errorf("%w: a share's delegation", ErrBridgeDelegationRefused)
	}
	return &BridgeDelegationRequest{
		NetworkId:             ids[0],
		SubjectSidecarId:      ids[1],
		WindowClientId:        ids[2],
		WindowClientPublicKey: delegation.GetWindowClientPublicKey(),
		TargetSidecarId:       ids[3],
		NotAfter:              time.UnixMilli(delegation.GetNotAfterMs()),
	}, nil
}

// One overlay link to one device.
type appOverlayLink struct {
	source    connect.TransferPath
	target    Id
	client    func() connect.UserNatClient
	closeLink func()
	cancel    context.CancelFunc
	// never closes: a link reaches one device for its life
	changed   chan struct{}
	closeOnce sync.Once
}

var _ SidecarEgressLink = (*appOverlayLink)(nil)

// See SidecarEgressLink: the enrolled sender's own client.
func (self *appOverlayLink) Source() connect.TransferPath {
	return self.source
}

// See SidecarEgressLink: a same-network link's mode.
func (self *appOverlayLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Network
}

// See SidecarEgressLink: refused, the packet still the caller's, while the link builds or has ended. The
// window's TCP sends it again.
func (self *appOverlayLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	client := self.client()
	if client == nil {
		return false
	}
	return client.SendPacket(source, provideMode, packet, timeout)
}

// See SidecarEgressLink: the device's client, known from the start, and no country.
func (self *appOverlayLink) Exit() (Id, string, bool, <-chan struct{}) {
	return self.target, "", true, self.changed
}

// See SidecarEgressLink: the dedicated link, joined.
func (self *appOverlayLink) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		self.closeLink()
	})
}
