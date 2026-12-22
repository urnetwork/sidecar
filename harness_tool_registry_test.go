//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"slices"
	"testing"
)

// A device's agents are served the tools that stand on its other components. The Harness once built its tools while
// those components were still constructing, so no device served any of these.
func TestSidecarHarnessServesTheToolsOfOtherComponents(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, testSidecarSettings(newTestSidecarPlatform()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := sidecar.CloseAndWait(ctx); err != nil {
			t.Error(err)
		}
	})
	harness, err := sidecar.Harness()
	if err != nil {
		t.Fatal(err)
	}
	served := harness.Tools().Names(HarnessProfileLocal)
	for _, name := range []string{WebFetchToolName, ListenersToolName, HarnessToolList} {
		if !slices.Contains(served, name) {
			t.Errorf("the device serves no %s among %q", name, served)
		}
	}
}
