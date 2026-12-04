//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"sync"
	"testing"
)

// Forces Harness shutdown to reach the agent publication wait before the
// clock reaches the coalescer's final delivery deadline.
func TestHarnessWorkShutdownWaitsAtAlreadyClosingAgent(t *testing.T) {
	waiting := make(chan struct{})
	arrived := sync.OnceFunc(func() { close(waiting) })
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "harness.shutdown.waiting_agent" {
			arrived()
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	testHarnessWorkGlobalShutdown(t, waiting)
}
