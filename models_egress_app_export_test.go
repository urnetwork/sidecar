//go:build !ios_extension && !sidecar_http && !js

// Test hooks for a synthetic provider in the external consumer tests.
package sidecar

import "context"

// A fake window must implement the same lifetime as the production one.
type AppExitWindowForTest = sidecarExitWindow

// Exercise the same slot and opening path without a live account.
func AppExitsForTest(links AppBridge, open func(context.Context, string) (AppExitWindowForTest, error)) *sidecarModelExits {
	return &sidecarModelExits{bridge: links, open: open}
}
