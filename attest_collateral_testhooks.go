//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The last hop of a device's own collateral fetch in a test. Which copy it asks for, when it asks, and every check of
// what came back stay the product's.

package sidecar

import (
	"crypto/x509"
	"errors"
)

// Sends this Sidecar's own fetches of CPU vendors' collateral out through dialer and trusts roots at their far end, in
// place of its links and the system's roots. Call it once, before the Sidecar's first remote call: nothing guards a
// later change.
func (self *Sidecar) InstallAttestCollateralEgressForTest(dialer ServiceEgressDialer, roots *x509.CertPool) error {
	if dialer == nil || roots == nil {
		return errors.New("a test's last hop needs its dialer and its roots")
	}
	client, err := self.AttestCollateralClient()
	if err != nil {
		return err
	}
	client.egress, client.vendorRootCAs = dialer, roots
	return nil
}
