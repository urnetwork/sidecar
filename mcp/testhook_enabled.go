//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension)) && sidecar_testhooks

// The sidecar_testhooks half of this package's test seams: each forwards to the root's entry point.

package mcp

import (
	"sync/atomic"

	"github.com/urnetwork/sidecar"
)

// Forwards to the root's hook.
func testHookSecret(kind string, secret []byte) {
	sidecar.TestHookSecret(kind, secret)
}

// Forwards to the root's hook.
func testHookBarrier(name string, key string) {
	sidecar.TestHookBarrier(name, key)
}

// What a test world does with a failed tool call's cause, nil for nothing.
var testToolFailed atomic.Pointer[func(name string, err error)]

// Has every server of this process report each failed tool call's cause, which its caller and the daemon's log never
// hold (I-7, I-13). Nil ends it.
func SetTestToolFailed(failed func(name string, err error)) {
	if failed == nil {
		testToolFailed.Store(nil)
		return
	}
	testToolFailed.Store(&failed)
}

// Reports to the test world.
func testHookToolFailed(name string, err error) {
	if failed := testToolFailed.Load(); failed != nil {
		(*failed)(name, err)
	}
}
