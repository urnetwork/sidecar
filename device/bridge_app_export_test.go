//go:build !ios_extension && !sidecar_http && !js

// A test-only constructor for a host that must refuse every synthetic request.
package device

import (
	"context"

	"github.com/urnetwork/connect"
)

// A synthetic window can never create a client. The settings are an app link's own, as OpenAppLink's callers hand them.
func AppHostForTest(refused error) (*BridgeAppHost, *connect.MultiClientSettings, error) {
	host := &BridgeAppHost{Settings: AppLinkBridgeSettings(), refused: refused, generate: func(context.Context, connect.Id) (connect.MultiClientGenerator, error) { panic("unexpected provider") }}
	settings, err := host.linkSettings()
	return host, settings, err
}
