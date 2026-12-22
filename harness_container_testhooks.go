//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Lets a test serve the enclave profile over a container of its own. A real
// enclave's daemon reserves the profile at measured boot (harness_serve_linux.go).
package sidecar

import (
	"testing"
)

// Makes the Harness of these settings an enclave's, its agents' commands run
// in container. Call it before the Sidecar opens.
func UseHarnessContainerForTest(t testing.TB, settings *HarnessSettings, container HarnessContainer) {
	t.Helper()
	if !testing.Testing() {
		panic("UseHarnessContainerForTest runs only in a test binary")
	}
	if settings == nil || container == nil || settings.container != nil {
		t.Fatal("the test names no Harness settings, no container, or a second one")
	}
	settings.container = container
}
