//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/specroutes"
)

// The model gateway's routes on a person's own computer (DESIGN-COMPUTE §8) and api/sidecar.yml's operations on that
// server match both ways, and the gateway's mux serves each one.
func TestGatewayRoutesMatchOpenApi(t *testing.T) {
	server := sidecar.NewGatewayServer(&sidecar.GatewayServerArgs{StateDirectory: t.TempDir()})
	t.Cleanup(server.Close)
	server.MountFronts(nil)
	patterns, mux := sidecar.GatewayServedForTest(server)
	served := slices.Sorted(slices.Values(patterns))
	documented := specroutes.HostOperations(t, "http://127.0.0.1:{port}")
	if len(served) == 0 || !slices.Equal(served, documented) {
		t.Errorf("the gateway serves %q, api/sidecar.yml documents %q", served, documented)
	}
	for _, path := range []string{"/v1/responses", "/v1/messages", "/v1/chat/completions"} {
		if _, pattern := mux.Handler(&http.Request{Method: http.MethodPost, URL: &url.URL{Path: path}}); pattern != "POST "+path {
			t.Errorf("the mux serves POST %s as %q", path, pattern)
		}
	}
}
