//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

// The compiler that the app asks for is of the Go release that the maker and the apps name (DESIGN-COMPUTE §58.3). It stands
// outside of the root's package, which imports nothing of goapp.
func TestReleaseGoToolchainPinHasTheAppsGo(t *testing.T) {
	pin := sidecar.ReleaseGoToolchainPin()
	if pin == nil || pin.GoVersion != goapp.ToolchainGoVersion {
		t.Fatalf("the pin is %+v, and the apps name %s", pin, goapp.ToolchainGoVersion)
	}
}
