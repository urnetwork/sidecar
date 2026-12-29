//go:build sidecar_testhooks && !ios_extension && !sidecar_http && (!js || sidecar_page)

// The sidecar_testhooks seam for what a device reads of the enclaves' image in the person's own cloud: a test's signed
// release under the test's keys, and the vendors' stand-ins, in place of ur's page, the keys built in and the vendors
// (cloud_enclave_release.go). Only the sidecar_testhooks build has it (§22.4), so no shipped build trusts a test key.

package sidecar

import (
	"errors"
	"sync"

	"github.com/urnetwork/connect/releasesig"
)

// What a test stands in for a device's own reads of a cloud enclave's release.
type cloudEnclaveTestRelease struct {
	source     CloudEnclaveReleaseSource
	keys       *releasesig.Keys
	collateral *AttestCollateralClient
}

// The releases tests stand in, by the settings a Sidecar is built with (SetEnclaveReleaseForTest).
var cloudEnclaveTestReleases sync.Map

// Makes a Sidecar built with these settings read its cloud enclaves' releases from source, trust keys alone for them, and
// read the vendors' collateral and Google's endorsements through collateral, a client with no cache
// (NewCloudAttestCollateralClient's). Call it before the Sidecar is made.
func (self *CloudSettings) SetEnclaveReleaseForTest(source CloudEnclaveReleaseSource, keys *releasesig.Keys, collateral *AttestCollateralClient) error {
	if source == nil || keys == nil || collateral == nil || !collateral.cloudEgressOnly() {
		return errors.New("a test's release of the enclaves' image needs its source, its keys and a collateral client with no cache")
	}
	cloudEnclaveTestReleases.Store(self, &cloudEnclaveTestRelease{source: source, keys: keys, collateral: collateral})
	return nil
}

// Stands the test release settings carry in for the device's own in args; nothing where they carry none.
func cloudEnclaveTestProviderArgs(settings *CloudSettings, args *CloudEnclaveProviderArgs) {
	value, ok := cloudEnclaveTestReleases.Load(settings)
	if !ok {
		return
	}
	release := value.(*cloudEnclaveTestRelease)
	args.Release, args.ReleaseKeys, args.Collateral = release.source, release.keys, release.collateral
}
