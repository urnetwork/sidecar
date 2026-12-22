//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// Local enrolled tests of connected services and calendar links reach their stand-in hosts through a private transport.
// The definitions, connections, disclosures, network policy and address rules stay the Sidecar's own.

package sidecar

import (
	"crypto/x509"
	"errors"
)

// Sets where a test-owned device's service egress leaves, and the roots its public hosts' certificates chain to, for the
// rest of its life. Call it after enrollment and before the device opens a session, while the test alone holds it.
func (self *Sidecar) InstallServiceEgressForTest(dialer ServiceEgressDialer, roots *x509.CertPool) error {
	if dialer == nil || roots == nil {
		return errors.New("the service egress fixture needs a private dialer and its local TLS roots")
	}
	component, err := sidecarComputeComponent[oauthComponent](self, oauthComponentName)
	if err != nil {
		return err
	}
	component.egress.dialer, component.egress.rootCAs = dialer, roots
	return nil
}
