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

// Each Sidecar's wizard is made once and kept, so a sign-in begun in one call is still open in the next; a make that
// fails keeps nothing, and another Sidecar gets its own.
func TestCloudWizardKeptPerSidecar(t *testing.T) {
	made := 0
	fail := false
	cache := &urCloudWizardCache{wizards: map[*sidecar.Sidecar]*sidecar.CloudWizard{}, make: func(running *sidecar.Sidecar) (*sidecar.CloudWizard, error) {
		if fail {
			return nil, sidecar.ErrSidecarNoIdentity
		}
		made += 1
		return &sidecar.CloudWizard{}, nil
	}}
	first, second := &sidecar.Sidecar{}, &sidecar.Sidecar{}
	fail = true
	if _, err := cache.wizard(first); err == nil {
		t.Fatal("a failed make answered a wizard")
	}
	fail = false
	wizard, err := cache.wizard(first)
	if err != nil {
		t.Fatal(err)
	}
	again, err := cache.wizard(first)
	if err != nil || again != wizard || made != 1 {
		t.Fatalf("the second call made another wizard: %d made", made)
	}
	other, err := cache.wizard(second)
	if err != nil || other == wizard || made != 2 {
		t.Fatalf("another Sidecar shares a wizard: %d made", made)
	}
}

// ur's daemon offers AWS through the root's adapter.
func TestCloudAwsRegisteredForTheDaemon(t *testing.T) {
	if urCloudAdapters[sidecar.CloudAws] == nil {
		t.Fatal("the daemon registers no AWS adapter")
	}
}
