//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A confirmed cloud operation keeps its daemon alive while an app is away (QD-1858).

package sidecar

import (
	"context"
	"testing"
)

// A run outlives the session. The automatic idle exit and an update restart both wait for its last step.
func TestCloudDaemonActiveCreateHoldsIdle(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	defer daemon.cancel()
	daemon.settings.AutoSpawned = true
	if !daemon.launchCloudCreate(func(ctx context.Context) { <-ctx.Done() }) {
		t.Fatal("a running daemon refused a step")
	}
	if _, idle := daemon.idleAt(); idle || daemon.Quiet(0) {
		t.Fatal("a daemon with an outstanding create allowed an idle exit or update restart")
	}
	daemon.cancel()
	daemon.cloudCreates.Wait()
	if !daemon.Quiet(0) {
		t.Fatal("a finished step still holds the daemon")
	}
	if daemon.launchCloudCreate(func(context.Context) {}) {
		t.Fatal("a stopped daemon launched a step")
	}
}
