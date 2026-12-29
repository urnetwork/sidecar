//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// Outside the package: goapp is no import of the root's.

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

// The compiler that the app asks for is the Go that the apps name.
func TestReleaseGoToolchainPinNamesTheAppsGo(t *testing.T) {
	pin := sidecar.ReleaseGoToolchainPin()
	if pin == nil || pin.GoVersion != goapp.ToolchainGoVersion {
		t.Fatalf("the pin is %+v, and the apps name %s", pin, goapp.ToolchainGoVersion)
	}
}
