//go:build !ios_extension && !sidecar_http && !js

// Refuse a host's local dial and every share, including an empty alias list.
package device_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	sidecardevice "github.com/urnetwork/sidecar/device"
)

// A dedicated network exit cannot dial locally, take a share, or grow its
// fixed provider window. Direct and automatic calls use separate sessions.
func TestAppExitNoLocalFallback(t *testing.T) {
	host, settings, err := sidecardevice.AppHostForTest(sidecar.ErrServiceEgressUnavailable)
	if err != nil {
		t.Fatal(err)
	}
	if err := sidecardevice.CheckBridgeLinkMultiClientSettings(settings, false); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.LocalDialContextSettings.DialContext(t.Context(), "tcp", "192.0.2.17:443"); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
		t.Fatalf("local fallback: %v", err)
	}
	if _, err := host.NewBridgeLink(t.Context(), connect.NewId(), connect.NewId(), []netip.Prefix{}, nil); !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
		t.Fatalf("share: %v", err)
	}
}
