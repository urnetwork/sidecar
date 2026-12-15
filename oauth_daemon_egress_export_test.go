//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// The route act over the device's connector and store, as Sidecar.SetConnectionEgress runs it.
func (self *ConnectDeviceForTest) SetEgress(ctx context.Context, origin SidecarActOrigin, label string, egress AclComputeEgress) (*ConnectionView, error) {
	return connectionSetEgress(ctx, self.Connector, origin, label, egress)
}
