//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"net/http"
	"net/url"
	"slices"
)

// What the gateway serves, for the test that holds it to api/sidecar.yml from outside of this package, as sidecartest is.

// Every route of the gateway, as the pattern its mux holds.
func (self *GatewayServer) PatternsForTest() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.patterns)
}

// The pattern that the mux serves a POST of path by.
func (self *GatewayServer) PatternOfPostForTest(path string) string {
	_, pattern := self.mux.Handler(&http.Request{Method: http.MethodPost, URL: &url.URL{Path: path}})
	return pattern
}
