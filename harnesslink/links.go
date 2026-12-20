//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The enrolled app and the Worker each originate a direct, sidecar-held
// overlay link. A VPN, browser or host cannot provide an alternative dial.
package harnesslink

import (
	"context"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A link the rules do not hold whole, or one to another network's host.
var ErrLink = device.ErrBridgeAppLink

// A dedicated client cannot use a share or dial locally.
type Host = device.BridgeAppHost

// Builds overlay links over the bridge's dedicated link.
type Links struct {
	Settings *device.BridgeSettings
}

var _ sidecar.PageOverlayLinks = (*Links)(nil)

// This local builder understands the dedicated target and its
// restricted delegation. A caller cannot advertise this over the wire.
func (self *Links) SupportsDedicatedHarness() bool {
	return self != nil && self.Settings != nil
}

// See sidecar.PageOverlayLinks.
func (self *Links) OpenLink(ctx context.Context, args *sidecar.PageOverlayLinkArgs, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	if !self.SupportsDedicatedHarness() {
		return nil, ErrLink
	}
	return (&sidecar.AppOverlayLinks{Bridge: self.Settings}).OpenLink(ctx, args, receive)
}

// What the link asks to have signed, from the body it would sign.
func DelegationRequest(delegation *bridge.WindowDelegation) (*sidecar.BridgeDelegationRequest, error) {
	return sidecar.AppDelegationRequest(delegation)
}

// The positive role marker and dedicated policy are both required.
// The desktop and app never obtain a generic dial to this address.
func PrivateRoute(route device.BridgeSshRoute, deviceId sidecar.Id, current func() bool, watch func(changed, lost func()) func()) (*sidecar.AppSshRoute, error) {
	if current == nil || watch == nil {
		return nil, ErrLink
	}
	link, err := route.PrivateLink(connect.Id(deviceId))
	if err != nil {
		return nil, err
	}
	return &sidecar.AppSshRoute{
		Agents: true, Sender: sidecar.Id(route.Sender), Address: route.Address,
		Link: link, Current: current, Watch: watch,
	}, nil
}
