//go:build !ios_extension && !sidecar_http && !js

// What session_rebuild_test.go, in sidecar_test, reaches of the rebuild: a rebuild by renderers a test names in place of
// this build's, standing in for another release's (QD-1631).

package sidecar

import (
	"context"
)

// SessionRebuild as a release that holds renderers alone rebuilds.
func SessionRebuildByRenderersForTest(ctx context.Context, args *SessionRebuildArgs, renderers ...SessionRenderer) (*SessionRebuilt, error) {
	held := map[string]SessionRenderer{}
	for _, renderer := range renderers {
		held[renderer.Id()] = renderer
	}
	return sessionRebuild(ctx, args, held)
}
