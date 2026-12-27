//go:build !js && !sidecar_http && !ios_extension

package sidecar

import "net/http"

// What ur.io's page asks a service that isn't URnetwork's through: nothing here, as no page runs outside of a browser.
func defaultPageTransport() http.RoundTripper {
	return &absoluteUrlTransport{transport: noSidecarApiTransport{}}
}
