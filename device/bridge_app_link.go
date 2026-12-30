//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Dedicated in-process links for the enrolled app and Worker. A fresh
// copy of the bridge settings belongs to exactly one signing window.
package device

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Refuse an incomplete target, a share, or an absent generation.
var ErrBridgeAppLink = errors.New("an overlay link this host does not build")

// A fixed provider window. The generator is private to the link's lifetime.
type BridgeAppHost struct {
	Settings *BridgeSettings
	Receive  connect.ReceivePacketFunction
	generate func(context.Context, connect.Id) (connect.MultiClientGenerator, error)
	refused  error
}

var _ BridgeHost = (*BridgeAppHost)(nil)

// A model exit requires direct links off: settings that allow one are refused, whatever the network allows its devices.
// All app windows refuse dialing from the local network stack.
func (self *BridgeAppHost) linkSettings() (*connect.MultiClientSettings, error) {
	settings := BridgeLinkMultiClientSettings(self.Settings)
	if err := CheckBridgeLinkMultiClientSettings(settings, false); err != nil {
		return nil, err
	}
	settings.LocalDialContextSettings = &connect.DialContextSettings{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, self.refused
	}}
	return settings, nil
}

// Only this network's dedicated target may mint a client.
func (self *BridgeAppHost) NewBridgeLink(ctx context.Context, target, subject connect.Id, shareAliases []netip.Prefix, sign func(connect.Id, []byte, time.Time) ([]byte, error)) (connect.UserNatClient, error) {
	if self == nil || self.generate == nil || self.Settings == nil || self.refused == nil {
		return nil, ErrBridgeAppLink
	}
	if shareAliases != nil {
		return nil, self.refused
	}
	settings, err := self.linkSettings()
	if err != nil {
		return nil, err
	}
	gen, err := self.generate(ctx, target)
	if err != nil {
		return nil, err
	}
	if gen == nil {
		return nil, ErrBridgeAppLink
	}
	return connect.NewRemoteUserNatMultiClient(ctx, NewBridgeLinkGenerator(ctx, gen, sign), self.Receive,
		protocol.ProvideMode_Network, settings), nil
}

// Open one link using the caller's short-lived signer and binding lookup.
// A rebuild always uses the same callbacks. The client read follows replacements.
func (self *BridgeSettings) OpenAppLink(ctx context.Context, network, subject []byte, rule *bridge.BridgeRuleLink,
	sign func(context.Context, *bridge.WindowDelegation) ([]byte, error),
	key func(context.Context, connect.Id, connect.Id) ([]byte, error),
	generate func(context.Context, connect.Id) (connect.MultiClientGenerator, error),
	receive connect.ReceivePacketFunction, refused error,
) (func() connect.UserNatClient, func(), error) {
	target, ok := BridgeComputeExitTarget(rule)
	if self == nil || !ok || sign == nil || key == nil || refused == nil {
		return nil, nil, ErrBridgeAppLink
	}
	settings := *self
	settings.LinkAllowDirect = false
	settings.LinkSign = sign
	settings.LinkTargetKey = key
	host := &BridgeAppHost{Settings: &settings, Receive: receive, generate: generate, refused: refused}
	link, err := NewBridgeDedicatedLink(ctx, host, &settings, network, subject, target)
	if err != nil {
		return nil, nil, err
	}
	return link.Client, link.Close, nil
}

// A selected model exit must never allow the direct route.
func (self *BridgeSettings) AllowsDirectLink() bool {
	return self == nil || self.LinkAllowDirect
}

// Each generator mints the single client a dedicated link needs.
func (self *BridgeSettings) WindowGenerator(create func(context.Context, connect.Id, *connect.ApiMultiClientGeneratorSettings) connect.MultiClientGenerator) func(context.Context, connect.Id) (connect.MultiClientGenerator, error) {
	if create == nil {
		return nil
	}
	return func(ctx context.Context, target connect.Id) (connect.MultiClientGenerator, error) {
		return create(ctx, target, BridgeLinkApiMultiClientGeneratorSettings(nil)), nil
	}
}
