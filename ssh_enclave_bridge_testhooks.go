//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A source-build test carries a device's flow to an enclave's one endpoint in place of the overlay, whose window needs
// the platform's VPN component. The endpoint and every check it makes stay as shipped.
package sidecar

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// The far end of a flow the bridge verified as device's, as an accepted overlay connection reaches the endpoint, with a
// delegation that ends at until.
func (self *EnclaveSshBinding) AcceptForTest(ctx context.Context, device Id, until time.Time) (net.Conn, error) {
	if !testing.Testing() {
		panic("AcceptForTest runs only in a test binary")
	}
	return self.bridge.accept(ctx, connect.BridgePrincipal{Subject: connect.Id(device), Network: connect.Id(self.bridge.network), NotAfter: until})
}
