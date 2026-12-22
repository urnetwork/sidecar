//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// threadRunContext, for the store's own test.
func ThreadRunContextForTest(ctx context.Context, settings *ThreadSettings) context.Context {
	return threadRunContext(ctx, settings)
}
