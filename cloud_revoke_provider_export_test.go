//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The external provider fixtures use this test-only bridge to call the private proof reader.
package sidecar

import (
	"context"
	"errors"
)

// Reads the named certificate, refusing adapters that cannot verify absence.
func CloudIdentityPresentForTest(ctx context.Context, adapter CloudAdapter, stack *CloudStackResources, digest string) (bool, error) {
	checker, ok := adapter.(interface {
		cloudIdentityPresent(context.Context, *CloudStackResources, string) (bool, error)
	})
	if !ok {
		return false, errors.New("no provider identity verifier installed")
	}
	return checker.cloudIdentityPresent(ctx, stack, digest)
}
