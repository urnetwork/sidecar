// ur daemon's cloud methods: served where the daemon hosts Sidecars, every act a Confirm method, none on the native
// host's allow-list.

package main

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon serves every cloud method, none on a target with no Sidecars, and the native host relays none.
func TestCloudMethodsServedByTheDaemonAlone(t *testing.T) {
	if methods := urCloudMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Fatalf("%d cloud methods on a target with no Sidecars", len(methods))
	}
	methods := urCloudMethods(&urDaemonNetwork{})
	names := []string{}
	for _, method := range methods {
		names = append(names, method.Name)
		if slices.Contains(nativeHostRelayedMethods, method.Name) {
			t.Errorf("the native host relays %s", method.Name)
		}
	}
	for _, name := range []string{sidecar.DaemonMethodCloudClouds, sidecar.DaemonMethodCloudPlan, sidecar.DaemonMethodCloudCreate,
		sidecar.DaemonMethodCloudStatus, sidecar.DaemonMethodCloudDelete, sidecar.DaemonMethodCloudShare} {
		if !slices.Contains(names, name) {
			t.Errorf("the daemon serves no %s", name)
		}
	}
	if !slices.ContainsFunc(methods, func(method *sidecar.DaemonMethod) bool {
		return method.Name == sidecar.DaemonMethodCloudCreate && method.Confirm
	}) {
		t.Fatal("cloud.create is no Confirm method")
	}
}
