//go:build (js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios))) && !ios_extension && !sidecar_http

package sidecar

import "context"

// This device gives no port a public name (tls_names.go).
type tlsNames struct{}

// None.
func newTlsNames(ctx context.Context, publisher *tlsPublisher, manager *TlsCertManager, args *TlsComponentArgs) *tlsNames {
	return nil
}

// Nothing to end.
func (self *tlsNames) close() {}

// Ends publisher's own publication: none waits here.
func (self *tlsNames) unpublish(ctx context.Context, publisher *tlsPublisher, host string, port int, origin SidecarActOrigin) error {
	return publisher.unpublish(ctx, host, port, origin)
}

// None waits.
func (self *tlsNames) waitsFor(host string, port int) bool {
	return false
}

// None waits.
func (self *tlsNames) waits() bool {
	return false
}

// settings as they came: no name of a port is there to ask a person for.
func (self *tlsNames) asking(ctx context.Context, settings *TlsRefileSettings) (*TlsRefileSettings, error) {
	return settings, nil
}

// What answers the person's other devices for the public names of this one's ports: nothing.
func (self *Sidecar) harnessNamesHandler() HarnessNamesHandler {
	return nil
}
