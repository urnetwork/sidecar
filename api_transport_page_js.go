//go:build js && !sidecar_http && !ios_extension

package sidecar

import "net/http"

// What ur.io's page asks a service that isn't URnetwork's through: the browser's own fetch, which net/http's default is
// there, for an absolute url alone.
func defaultPageTransport() http.RoundTripper {
	return &absoluteUrlTransport{transport: http.DefaultTransport}
}
