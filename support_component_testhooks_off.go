//go:build !sidecar_testhooks && !ios_extension && !sidecar_http

// Every build but sidecar_testhooks stands no workspace in (support_component_testhooks.go): a Sidecar's support client
// dials the host its signed policy names, over its own transport.

package sidecar

import "net/http"

// No client of a test's.
func supportServiceClient() *http.Client {
	return nil
}
