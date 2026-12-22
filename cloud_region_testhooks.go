//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"time"
)

// Stands connect in for the connection a region read times to a cloud's own endpoint, which is a public host: connect
// answers how far the region named by host is from the device, 0 for one that does not answer. Set it before the Sidecar
// is made.
func (self *CloudSettings) SetRegionConnectForTest(connect func(ctx context.Context, host string) time.Duration) {
	self.regionConnect = connect
}
