//go:build !js

// The forwarding extension's stand-in for the store handle (sidecar_store_handle_none.go) repeats the clients'
// endpoint seam because the two files compile on opposite legs: a change to one that skipped the other would give the
// extension's evs and gkm clients a different StorageEndpoint than every other leg's.

package sidecar

import (
	"go/build"
	"testing"
)

// StorageEndpoint is one declaration, its comments too, in the handle and in the extension's stand-in, and each file
// is on its own side of the extension's leg.
func TestStoreEndpointTwinKeepsTheSharedSource(t *testing.T) {
	extension := build.Default
	extension.GOOS = "ios"
	extension.GOARCH = "arm64"
	extension.CgoEnabled = false
	extension.BuildTags = []string{"ios", "ios_extension", "sdk_mobile_bind"}
	for _, c := range []struct {
		goFile string
		onLeg  bool
	}{
		{goFile: "sidecar_store_handle.go", onLeg: false},
		{goFile: "sidecar_store_handle_none.go", onLeg: true},
	} {
		matched, err := extension.MatchFile(".", c.goFile)
		if err != nil {
			t.Fatal(err)
		}
		if matched != c.onLeg {
			t.Errorf("%s on the forwarding extension's leg: %t", c.goFile, matched)
		}
	}
	source, found := declarationSources(t, "sidecar_store_handle.go")["StorageEndpoint"]
	twinSource, twinFound := declarationSources(t, "sidecar_store_handle_none.go")["StorageEndpoint"]
	if !found || !twinFound {
		t.Fatalf("StorageEndpoint is not in both sidecar_store_handle.go and sidecar_store_handle_none.go")
	}
	if source != twinSource {
		t.Errorf("StorageEndpoint differs between sidecar_store_handle.go and sidecar_store_handle_none.go:\n%s\n\n%s", source, twinSource)
	}
}
