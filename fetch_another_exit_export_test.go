//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
)

// Whether a fetch under ctx asks for another exit than the one its egress last chose.
func FetchAnotherExitForTest(ctx context.Context) bool {
	return ctx.Value(fetchAnotherExitKey{}) != nil
}
