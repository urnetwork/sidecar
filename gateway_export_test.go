//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import "net/http"

// What the server serves, for TestGatewayRoutesMatchOpenApi, which reads api/sidecar.yml from outside the package.
func GatewayServedForTest(server *GatewayServer) ([]string, *http.ServeMux) {
	return server.patterns, server.mux
}
