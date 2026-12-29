//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// Stands connect in for the connection a region read times to a cloud's own endpoint, which is a public host: connect
// answers how far the region named by host is from the device, 0 for one that does not answer. Set it before the Sidecar
// is made.
func (self *CloudSettings) SetRegionConnectForTest(connect func(ctx context.Context, host string) time.Duration) {
	self.regionConnect = connect
}

// Stands the given transports in for the networks the adapters reach Google Cloud and AWS on, for the wizard and for
// the access removal of a revoked device alike: gcp carries the REST calls, gcpMtls the token exchange under a device's
// leaf, aws every AWS call; a nil one leaves the adapter its own. Set it before the Sidecar is made.
func (self *CloudSettings) SetTransportsForTest(gcp http.RoundTripper,
	gcpMtls func(certificate *tls.Certificate) http.RoundTripper, aws http.RoundTripper) {
	self.gcpTransport, self.gcpMtlsTransport, self.awsTransport = gcp, gcpMtls, aws
}

// Stands clock in for the Sidecar's in the wizard's own waits and lapses, its invites', its console waits' and its
// sign-ins', so a test passes an invite's fifteen minutes without living them. The adapters keep the Sidecar's clock.
// Set it before the Sidecar is made.
func (self *CloudSettings) SetWizardClockForTest(clock Clock) {
	self.wizardClock = clock
}

// Stands source in for the page of the releases, which is a public host, and keys for the release keys, whose private
// halves no test has: a device under test then checks the release of the enclaves' images as every device does, against
// what the test signed. Set it before the Sidecar is made.
func (self *CloudSettings) SetEnclaveReleaseForTest(source CloudEnclaveReleaseSource, keys *releasesig.Keys) {
	self.enclaveRelease, self.enclaveReleaseKeys = source, keys
}

// Stands collateral, a client that asks no cache, in for the one that fetches the chip makers' and Google's certificates
// over the Sidecar's own egress, which reaches no test's stand-ins: the evidence of an enclave in the person's own cloud
// is checked as on every device. Set it before the Sidecar is made.
func (self *CloudSettings) SetEnclaveCollateralForTest(collateral *AttestCollateralClient) {
	self.enclaveCollateral = func() *AttestCollateralClient { return collateral }
}

// Sets what the wizard sets on a sign-in it holds (CloudWizard.SignInBegin), for a test that drives an adapter alone: the
// stack the sign-in is for, the zero Id for a new stack, and when it lapses.
func (self *CloudSignInStart) HoldForTest(stackId Id, expiresAt time.Time) {
	self.stackId, self.ExpiresMs = stackId, expiresAt.UnixMilli()
}
