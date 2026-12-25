//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The tools a running Sidecar's Harness holds.

import (
	"slices"
	"testing"
)

// A running Sidecar's Harness holds the tools whose constructors reach another compute component. The Harness is a
// compute component itself, so built with it they found none: web_fetch, listeners_list and harness_list were left out
// on every device, and web_search had no URL list to hold a tainted run's query to (DESIGN-COMPUTE §7.5, §22.5).
func TestSidecarHarnessHoldsTheToolsThatReachOtherComponents(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	core := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	harness, err := core.Harness()
	if err != nil {
		t.Fatal(err)
	}
	names := harness.Tools().Names(HarnessProfileLocal)
	for _, name := range []string{WebFetchToolName, ListenersToolName, HarnessToolList, WebSearchToolName} {
		if !slices.Contains(names, name) {
			t.Errorf("the local profile lacks %s: %v", name, names)
		}
	}
	runUrls, err := core.FetchRunUrls()
	if err != nil {
		t.Fatal(err)
	}
	tool, _, ok := harness.Tools().Tool(WebSearchToolName, HarnessProfileLocal)
	if !ok {
		t.Fatalf("no %s", WebSearchToolName)
	}
	if search := tool.(*WebSearchTool); search.runUrls != WebSearchRunUrls(runUrls) {
		t.Errorf("%s holds the list %v, not the one %s shares", WebSearchToolName, search.runUrls, WebFetchToolName)
	}
}
