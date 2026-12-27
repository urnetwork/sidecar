//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The last hop of a model call in a test. Every check before it (the person's
// choice, the network's policy, the exit's standing and name) stays the product's.

package sidecar

import (
	"crypto/x509"
	"errors"
)

// Sends this Sidecar's own calls out through dialer and trusts roots at their far end, in place of its links and the
// system's roots. Call it once, before the Sidecar's first call: nothing guards a later change.
func (self *Sidecar) InstallServiceEgressDialerForTest(dialer ServiceEgressDialer, roots *x509.CertPool) error {
	if dialer == nil || roots == nil {
		return errors.New("a test's last hop needs its dialer and its roots")
	}
	egress, err := self.ServiceEgress()
	if err != nil {
		return err
	}
	egress.dialer, egress.rootCAs = dialer, roots
	return nil
}

// Sends an enclave's own direct route out through dialer, in place of its host's network. The enclave still reads its
// egress mode and its standing at each call.
func (self *Sidecar) InstallEnclaveDirectDialerForTest(dialer ServiceEgressDialer) error {
	if dialer == nil {
		return errors.New("a test's last hop needs its dialer")
	}
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return err
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	component.direct = dialer
	return nil
}
