package sidecar

import "context"

// withRequestPause, for the writer's tests, which stand outside the package.
func WithRequestPause(ctx context.Context, pause func() func()) context.Context {
	return withRequestPause(ctx, pause)
}
