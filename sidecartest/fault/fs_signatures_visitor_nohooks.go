//go:build !sidecar_testhooks || sidecar_http || ios_extension

// Keep the ordinary catalog reader independent of the synthetic TLS listener.
package fault

import (
	"context"
	"errors"
)

// Gate generation reads the clause in this build, but only the gate's tagged
// tests have a test listener. A run without one must never report success.
func fs150VerifyVisitor(ctx context.Context, net *Net, reject bool) error {
	return errors.New("FS-150 visitor service requires the sidecar_testhooks TLS listener")
}
